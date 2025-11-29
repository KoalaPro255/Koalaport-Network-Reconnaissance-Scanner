#!/bin/python3

import socket
import threading
import argparse
from queue import Queue
from datetime import datetime
import sys

# --- CONFIGURATION ---
DEFAULT_THREADS = 100
TIMEOUT = 0.5 
print_lock = threading.Lock() 
results_file = None
open_ports_summary = []

# --- Helper Functions ---

def get_os_hint(port):
    """Provides a basic OS/Service hint based on common open ports."""
    if port == 22:
        return "(SSH - Linux/macOS/Router)"
    elif port == 80 or port == 443:
        return "(HTTP/HTTPS - Web Server)"
    elif port == 3389:
        return "(RDP - Windows)"
    elif port == 21:
        return "(FTP)"
    elif port == 23:
        return "(Telnet)"
    elif port == 139 or port == 445:
        return "(SMB/NetBIOS - Windows File Sharing)"
    else:
        return ""

def write_results(target_ip, port, banner=None):
    """Writes results to the console with color and optionally to a file."""
    global results_file
    
    # OS Hinting
    hint = get_os_hint(port)
    
    # Colored Output for Console
    console_output = f"Port {port:5}: \033[92mOPEN\033[0m {hint}"
    if banner:
        # Format the banner to be more readable
        safe_banner = banner.strip().replace('\n', ' ')
        console_output += f" -> Banner: \033[93m{safe_banner[:60]}...\033[0m" # Truncate long banners

    # File Output (no color codes)
    file_output = f"[{target_ip}] Port {port}: OPEN {hint}"
    if banner:
        file_output += f" -> Banner: {banner.strip().replace('\n', ' ')}"
        
    with print_lock:
        print(console_output)
        if results_file:
            results_file.write(file_output + "\n")
            
    # Add to summary for final report
    open_ports_summary.append(port)


# --- Core Scanner Functions ---

def scan_port(target_ip, port):
    """
    Attempts a connection and grabs banner if successful.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(TIMEOUT)
    banner = None
    
    try:
        # Check connection (Port Scan)
        result = s.connect_ex((target_ip, port)) 
        if result == 0:
            # Banner Grabbing
            try:
                # Send a simple request or just wait for a greeting
                s.send(b'GET / HTTP/1.0\r\n\r\n')
                banner = s.recv(1024).decode('utf-8', errors='ignore')
            except socket.timeout:
                banner = "No service banner detected within timeout."
            except Exception as e:
                banner = f"Banner grab failed: {e}"
            
            write_results(target_ip, port, banner)
            
    except Exception:
        # Handles errors like Network unreachable, Host Down, etc.
        pass 
    finally:
        s.close()

def worker(q, target_ip):
    """Worker function for the thread pool to process ports."""
    while True:
        try:
            port = q.get(timeout=1) # Get port from queue
            scan_port(target_ip, port)
        except Queue.Empty:
            # Queue is empty, worker can stop
            break
        except Exception:
            pass
        finally:
            q.task_done()

def start_scan(target_name, target_ip, port_list, thread_count):
    """Orchestrates the multithreaded scan for a single target."""
    print(f"\n--- Scanning \033[94m{target_name}\033[0m ({target_ip}) ---")
    
    q = Queue()
    for port in port_list:
        q.put(port)
        
    threads = []
    for _ in range(thread_count):
        # Pass the IP string, NOT the hostname, to the worker
        t = threading.Thread(target=worker, args=(q, target_ip))
        t.daemon = True 
        threads.append(t)
        t.start()
    
    # Wait for all threads to finish their work
    q.join()
    
    print("-" * 50)
    if open_ports_summary:
        print(f"Total Open Ports: \033[92m{len(open_ports_summary)}\033[0m")
        print(f"Summary: {', '.join(map(str, sorted(open_ports_summary)))}")
    else:
        print("No open ports found in the specified range.")
    print("-" * 50)

# --- Main Execution ---

def parse_ports(port_str):
    """Parses port range (1-100) or list (22,80,443) into a list of integers."""
    ports = set()
    for part in port_str.split(','):
        if '-' in part:
            start, end = map(int, part.split('-'))
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    return sorted(list(ports))

def main():
    parser = argparse.ArgumentParser(description="An advanced, multithreaded network reconnaissance scanner.")
    parser.add_argument("targets", help="Target(s) to scan (comma-separated IPs/Hostnames or a single target).")
    parser.add_argument("-p", "--ports", help="Port range (e.g., 1-100) or comma-separated list (e.g., 22,80,443).", default="1-1024")
    parser.add_argument("-t", "--threads", type=int, help=f"Number of threads (default: {DEFAULT_THREADS}).", default=DEFAULT_THREADS)
    parser.add_argument("-o", "--output", help="Write results to this file.", default=None)
    
    args = parser.parse_args()
    
    # Global setup
    global results_file, TIMEOUT
    TIMEOUT = 0.5 
    
    # --- FIX APPLIED HERE: Resolve all targets ONCE before scanning ---
    resolved_targets = []
    for t_name in [t.strip() for t in args.targets.split(',')]:
        try:
            t_ip = socket.gethostbyname(t_name)
            resolved_targets.append((t_name, t_ip))
        except socket.gaierror:
            print(f"[-] Error: Could not resolve target '{t_name}'. Skipping.")

    if not resolved_targets:
        print("[-] Fatal: No valid targets could be resolved. Exiting.")
        sys.exit(1)
            
    port_list = parse_ports(args.ports)

    # Prepare file output
    if args.output:
        try:
            results_file = open(args.output, 'w')
            results_file.write(f"Scan Report - Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            results_file.write(f"Targets: {', '.join([n for n, i in resolved_targets])}\n")
            results_file.write(f"Ports: {args.ports}\n\n")
            print(f"\n[INFO] Results will be saved to: \033[96m{args.output}\033[0m")
        except Exception as e:
            print(f"[-] Error opening file: {e}. Running scan without file output.")
            results_file = None

    # Global scan start
    print("\n" + "=" * 60)
    print(f"Recon Scan Starting at: {datetime.now().strftime('%H:%M:%S')} | Targets: {len(resolved_targets)} | Ports: {len(port_list)}")
    print("=" * 60)
    
    try:
        for target_name, target_ip in resolved_targets:
            global open_ports_summary
            open_ports_summary = [] # Reset summary for each target
            start_scan(target_name, target_ip, port_list, args.threads)
            
    except Exception as e:
        print(f"\n[-] An unexpected error occurred: {e}")
    finally:
        if results_file:
            results_file.close()
            print(f"\n[INFO] Scan completed and results saved to \033[96m{args.output}\033[0m.")
        print("\nScan completed.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user (Ctrl+C). Exiting.")
        if results_file:
            results_file.close()
        sys.exit(0)
