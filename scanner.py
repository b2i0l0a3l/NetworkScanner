import scapy.all as scapy
import argparse
import sys

def get_arguments():
    parser = argparse.ArgumentParser(description="Simple Network Scanner using ARP")
    parser.add_argument("-t", "--target", dest="target", required=True, 
                        help="Target IP / IP range. Example: 192.168.1.1/24")
    options = parser.parse_args()
    return options

def scan(ip):
    try:
        arp_request = scapy.ARP(pdst=ip)
        broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
        arp_request_broadcast = broadcast/arp_request
        answered_list = scapy.srp(arp_request_broadcast, timeout=2, verbose=False)[0]
        
        clients_list = []
        for element in answered_list:
            client_dict = {"ip": element[1].psrc, "mac": element[1].hwsrc}
            clients_list.append(client_dict)
            
        return clients_list
    except PermissionError:
        print("[-] Permission denied. Please run this script with sudo/administrator privileges.")
        sys.exit(1)
    except Exception as e:
        print(f"[-] An error occurred: {e}")
        sys.exit(1)

def print_result(results_list):
    if not results_list:
        print("No devices found or scan failed.")
        return
        
    print("IP Address\t\tMAC Address")
    print("-----------------------------------------")
    for client in results_list:
        print(f"{client['ip']}\t\t{client['mac']}")

if __name__ == "__main__":
    options = get_arguments()
    print(f"[*] Scanning target: {options.target} ...")
    scan_result = scan(options.target)
    print_result(scan_result)
