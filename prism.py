"""
Prism - local network scanner backend.

Detects the local subnet, sweeps it for live hosts, and probes each host
for a fixed set of common service ports. Results are served as JSON and
rendered by index.html.
"""

import ipaddress
import socket
import subprocess
import threading
import platform
import re
import errno
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from flask import Flask, jsonify, send_from_directory

app = Flask(__name__)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# Common service ports to probe on each discovered host.
PORTS_TO_SCAN = (
    21, 22, 23, 25, 53, 80, 88, 110, 135, 139, 143, 389, 443, 445, 464,
    587, 636, 993, 995, 1433, 3268, 3269, 3306, 3389, 5985, 5986, 8080, 8443, 9389,
)

COMMAND_TIMEOUT_SECONDS = 3      # timeout for shell commands (ipconfig / ip route)
PORT_CONNECT_TIMEOUT_SECONDS = 0.4  # timeout for each individual port probe
MAX_HOSTS_SCANNED_CONCURRENTLY = 64
MAX_PORTS_SCANNED_CONCURRENTLY = 256

# Shared, thread-safe scan state. Every field is guarded by scan_state["lock"].
scan_state = {
    "hosts": {},           # ip -> {ip, ports, time, _sort_key}
    "addresses_scanned": 0,
    "is_scanning": False,
    "subnet": "",
    "source_ip": "",
    "gateway_ip": "",
    "lock": threading.Lock(),
    "stop_requested": False,
    "scan_generation": 0,  # incremented on every start/clear to invalidate old scans
}

# Shared pool used to probe ports in parallel for each host.
port_scan_executor = ThreadPoolExecutor(max_workers=MAX_PORTS_SCANNED_CONCURRENTLY)


# ---------------------------------------------------------------------------
# Network detection helpers
# ---------------------------------------------------------------------------

def run_shell_command(command_args):
    """Run a shell command and return its stdout, or "" on failure/timeout."""
    try:
        result = subprocess.run(
            command_args,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=COMMAND_TIMEOUT_SECONDS,
            text=True,
        )
        return result.stdout
    except (subprocess.TimeoutExpired, OSError):
        return ""


def get_default_gateway_ip():
    """Return the machine's default gateway IP, or None if it can't be found."""
    if platform.system().lower() == "windows":
        output = run_shell_command(["ipconfig"])
        match = re.search(r"Default Gateway[ .]*:\s*([\d.]+)", output)
        return match.group(1) if match else None

    output = run_shell_command(["ip", "route", "show", "default"])
    match = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", output)
    return match.group(1) if match else None


def get_local_ip():
    """Return this machine's LAN IP by opening a dummy UDP socket to 8.8.8.8."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    finally:
        sock.close()


def get_subnet_for_ip(local_ip):
    """
    Determine the IPv4 network (CIDR) that local_ip belongs to.

    Large networks (prefix shorter than /24) are clamped down to the
    /24 containing local_ip, so a scan never covers more than 254 hosts.
    """
    is_windows = platform.system().lower() == "windows"

    if is_windows:
        # ipconfig output is split into per-adapter blocks separated by blank lines.
        adapter_blocks = re.split(r"\r?\n\r?\n", run_shell_command(["ipconfig"]))
        for block in adapter_blocks:
            mask_match = re.search(r"Subnet Mask[ .]*:\s*([\d.]+)", block)
            if local_ip in block and mask_match:
                network = ipaddress.ip_interface(f"{local_ip}/{mask_match.group(1)}").network
                break
        else:
            raise RuntimeError("Could not determine subnet mask")
    else:
        for line in run_shell_command(["ip", "-o", "-f", "inet", "addr", "show"]).splitlines():
            match = re.search(r"inet (\d+\.\d+\.\d+\.\d+/\d+)", line)
            if match and match.group(1).split("/")[0] == local_ip:
                network = ipaddress.ip_interface(match.group(1)).network
                break
        else:
            raise RuntimeError("Could not determine subnet mask")

    if network.prefixlen < 24:
        full_network = ipaddress.ip_interface(f"{local_ip}/{network.prefixlen}").network
        for subnet in full_network.subnets(new_prefix=24):
            if ipaddress.ip_address(local_ip) in subnet:
                return subnet

    return network


def ip_sort_key(ip_string):
    """Sort key that orders IPv4 addresses numerically (not alphabetically)."""
    return tuple(int(octet) for octet in ip_string.split("."))


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------

def probe_port(ip, port):
    """
    Attempt a TCP connection to ip:port.

    Returns:
        "open"   - connection succeeded
        "closed" - host responded with a refusal (host is alive, port is closed)
        None     - no response (host likely offline, or filtered)
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(PORT_CONNECT_TIMEOUT_SECONDS)
            error_code = sock.connect_ex((str(ip), port))
            if error_code == 0:
                return "open"
            if error_code == errno.ECONNREFUSED:
                return "closed"
            return None
    except OSError:
        return None


def scan_single_host(ip, generation):
    """Probe every port in PORTS_TO_SCAN for one host and record it if alive."""
    with scan_state["lock"]:
        if scan_state["stop_requested"] or scan_state["scan_generation"] != generation:
            return

    futures = {port_scan_executor.submit(probe_port, ip, port): port for port in PORTS_TO_SCAN}
    port_results = {futures[future]: future.result() for future in as_completed(futures)}

    open_ports = sorted(port for port, result in port_results.items() if result == "open")
    host_is_alive = bool(open_ports) or any(result == "closed" for result in port_results.values())

    with scan_state["lock"]:
        if scan_state["scan_generation"] != generation:
            return  # a newer scan has started; discard this result

        scan_state["addresses_scanned"] += 1

        if host_is_alive:
            ip_string = str(ip)
            scan_state["hosts"][ip_string] = {
                "ip": ip_string,
                "ports": open_ports,
                "time": datetime.now().strftime("%H:%M:%S"),
                "_sort_key": ip_sort_key(ip_string),
            }


def run_subnet_sweep(network, generation):
    """Scan every host address in `network`, updating scan_state as results arrive."""
    host_executor = ThreadPoolExecutor(max_workers=MAX_HOSTS_SCANNED_CONCURRENTLY)
    try:
        futures = [host_executor.submit(scan_single_host, ip, generation) for ip in network.hosts()]
        for future in as_completed(futures):
            with scan_state["lock"]:
                if scan_state["stop_requested"] or scan_state["scan_generation"] != generation:
                    break
    except Exception:
        pass
    finally:
        host_executor.shutdown(wait=False, cancel_futures=True)
        with scan_state["lock"]:
            if scan_state["scan_generation"] == generation:
                scan_state["is_scanning"] = False


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return send_from_directory(".", "index.html")


@app.route("/start", methods=["POST"])
def start_scan():
    with scan_state["lock"]:
        if scan_state["is_scanning"]:
            return jsonify({"status": "error", "message": "Scan already running"})
        scan_state["is_scanning"] = True

    try:
        local_ip = get_local_ip()
        network = get_subnet_for_ip(local_ip)
    except Exception as e:
        with scan_state["lock"]:
            scan_state["is_scanning"] = False
        return jsonify({"status": "error", "message": str(e)})

    gateway_ip = get_default_gateway_ip()

    with scan_state["lock"]:
        scan_state["scan_generation"] += 1
        generation = scan_state["scan_generation"]
        scan_state.update({
            "hosts": {},
            "addresses_scanned": 0,
            "subnet": str(network),
            "source_ip": local_ip,
            "gateway_ip": gateway_ip or "",
            "stop_requested": False,
        })

    threading.Thread(target=run_subnet_sweep, args=(network, generation), daemon=True).start()

    return jsonify({
        "status": "ok",
        "subnet": str(network),
        "source_ip": local_ip,
        "gateway_ip": gateway_ip,
    })


@app.route("/clear", methods=["POST"])
def clear_scan():
    with scan_state["lock"]:
        scan_state["scan_generation"] += 1  # invalidates any in-flight scan
        scan_state.update({
            "stop_requested": True,
            "is_scanning": False,
            "hosts": {},
            "addresses_scanned": 0,
            "subnet": "",
            "source_ip": "",
            "gateway_ip": "",
        })

    return jsonify({"status": "ok"})


@app.route("/data")
def get_scan_data():
    with scan_state["lock"]:
        sorted_hosts = sorted(scan_state["hosts"].values(), key=lambda h: h["_sort_key"])
        sorted_hosts = [{k: v for k, v in host.items() if k != "_sort_key"} for host in sorted_hosts]

        return jsonify({
            "hosts": sorted_hosts,
            "scanned": scan_state["addresses_scanned"],
            "scanning": scan_state["is_scanning"],
            "subnet": scan_state["subnet"],
            "source_ip": scan_state["source_ip"],
            "gateway_ip": scan_state["gateway_ip"],
        })


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
