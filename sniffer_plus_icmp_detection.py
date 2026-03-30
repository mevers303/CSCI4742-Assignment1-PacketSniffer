import socket
import struct
from collections import deque
import time
import argparse
import platform
from pathlib import Path
import datetime

# GLOBALS

# deque to store 10 minutes of packets
packet_history = deque()
# timestamp of last file dump
last_dump_time = 0
# log file name
log_file = None
# network interface to sniff on
interface = None
# 3 second window
three_seconds = {}
# 30 minute window
thirty_minutes = {}
# set of IPs we've already alerted on
already_alerted_ips = set()
# the last time we printed a message
last_print_time = 0



# argument parsing function
def parse_args():
    parser = argparse.ArgumentParser(description='A simple packet sniffer')
    parser.add_argument('--interface', '-i', type=str, default='eth0', help='Network interface to sniff on (default: eth0)')
    parser.add_argument('--output', '-o', type=str, default=None, help='Output file for packet history (default: (no logging)')

    args = parser.parse_args()
    global interface, log_file
    interface = args.interface
    log_file = args.output


def parse_dns(data):
    try:
        transaction_id, flags, questions, answer_rrs, authority_rrs, additional_rrs = struct.unpack('!HHHHHH', data[:12])
        return {
            'Transaction ID': transaction_id,
            'Flags': flags,
            'Questions': questions,
            'Answer RRs': answer_rrs,
            'Authority RRs': authority_rrs,
            'Additional RRs': additional_rrs
        }
    except struct.error:
        return None



def parse_http(data):
    try:
        return {
            'HTTP Data': data.decode('utf-8')
        }
    except UnicodeDecodeError:
        return None



def icmp_dissect(icmp_data):
    icmp_type, icmp_code, checksum = struct.unpack('!BBH', icmp_data[:4])
    return {
        'Type': icmp_type,
        'Code': icmp_code,
        'Checksum': checksum,
        'Payload': icmp_data[4:]
    }



def udp_dissect(data):
    src_port, dest_port = struct.unpack('!HH', data[:4])
    return {
        'Source Port': src_port,
        'Destination Port': dest_port,
        'Payload': data[8:]
    }



def tcp_dissect(transport_data):
    src_port, dest_port, sequence, acknowledgement, offset_reserved_flags = struct.unpack('!HHLLH', transport_data[:14])
    tcp_header_length = (offset_reserved_flags >> 12) * 4
    flags = offset_reserved_flags & 0x1FF
    flag_status = {
        'ACK': bool(flags & 0x10),
        'RST': bool(flags & 0x04),
        'SYN': bool(flags & 0x02),
        'FIN': bool(flags & 0x01)
    }
    return {
        'Source Port': src_port,
        'Destination Port': dest_port,
        'Sequence Number': sequence,
        'Acknowledgment Number': acknowledgement,
        'Flags': flag_status,
        'Payload': transport_data[tcp_header_length:]
    }


def ipv4_dissect(ip_data):
    version_ihl, tos, total_length, id, flags_offset, ttl, protocol, checksum, src, dest = struct.unpack('!BBHHHBBH4s4s', ip_data[:20])
    return {
        'Source IP': '.'.join(map(str, src)),
        'Destination IP': '.'.join(map(str, dest)),
        'Protocol': protocol,
        'Data': ip_data[20:]
    }



def ethernet_dissect(ethernet_data):
    dest_mac, src_mac, protocol = struct.unpack('!6s6sH', ethernet_data[:14])
    return {
        'Destination MAC': ':'.join(map('{:02x}'.format, dest_mac)).upper(),
        'Source MAC': ':'.join(map('{:02x}'.format, src_mac)).upper(),
        'Protocol': socket.htons(protocol),
        'Data': ethernet_data[14:]
    }


# cut out 
def refresh_windows():
    global three_seconds, thirty_minutes

    current_time = time.time()

    # refresh 3 second window
    for ip, timestamps in three_seconds.items():
        three_seconds[ip] = [timestamp for timestamp in timestamps if current_time - timestamp <= 3]
        if len(three_seconds[ip]) == 0:
            del three_seconds[ip]

    # refresh 30 minute window
    for ip, timestamp in thirty_minutes.items():
        if current_time - timestamp >= 30 * 60:
            del thirty_minutes[ip]



def log_packet(log_data):
    global last_dump_time
    global packet_history
    global log_file

    # save the packet to our in-memory history
    packet_history.append(log_data)
    # well use the current timestamp a few times
    current_time = time.time()

    # if it's been more than 10 seconds and the oldest packet is older than 10 minutes, dump packets older than 10 minutes to file and clear from memory
    if current_time - last_dump_time > 10 and current_time - packet_history[0]["Timestamp"] > 10 * 60:

        # number of packets we've dumped
        dumped_packets = 0

        # if log_file is None, we just want to clear old packets from memory without writing to file
        if log_file is None:
            while current_time - packet_history[0]["Timestamp"] > 10 * 60:  # 10 minutes
                packet_history.popleft()
                dumped_packets += 1
            print(f"Cleared {dumped_packets} packets from memory.  {len(packet_history)} packets remain in memory.")
            return
        
        new_file = False
        if not Path(log_file).exists():
            new_file = True

        # write to file
        with open(log_file, 'a') as f:
            # if this is a new file, write the header
            if new_file:
                f.write("Timestamp,Source IP,Destination IP,Destination Port,Protocol,TCP Flags/ICMP Type\n")
            
            # pop packets from the left of the deque until we find a packet that is less than 10 minutes old, writing each popped packet to file
            while current_time - packet_history[0]["Timestamp"] > 10 * 60:  # 10 minutes
                # pop_left() will remove the packet from memory
                packet = packet_history.popleft()
                f.write(f"{packet['Timestamp']},{packet['Source IP']},{packet['Destination IP']},{packet['Destination Port']},{packet['Protocol']},{packet['TCP Flags']}\n")
                dumped_packets += 1

        if dumped_packets > 0:
            print(f"Dumped {dumped_packets} packets to file. {len(packet_history)} packets remain in memory.")
        



def main():
    global interface
    global three_seconds
    global thirty_minutes
    global already_alerted_ips
    global last_print_time

    # parse command line arguments
    parse_args()

    packets = socket.socket(socket.PF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    if platform.system() == "Linux":
        packets.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode())
    
    while True:
        raw_data, address = packets.recvfrom(65536)
        # print(raw_data)

        eth_info = ethernet_dissect(raw_data)
        # print(f"Destination MAC: {eth_info['Destination MAC']}, Source MAC: {eth_info['Source MAC']}, Protocol: {eth_info['Protocol']}")

        if eth_info['Protocol'] == 8:  # IPv4

            # parse the IP header and extract protocol information
            ip_info = ipv4_dissect(eth_info['Data'])
            # print(f"Source IP: {ip_info['Source IP']}, Destination IP: {ip_info['Destination IP']}, Protocol: {ip_info['Protocol']}")

            # start to build our log data structure with the IP info
            log_data = {
                "Timestamp": time.time(),
                "Source IP": ip_info["Source IP"],
                "Destination IP": ip_info['Destination IP'],
                "Destination Port": None,  # we'll fill this in later if it's TCP or UDP
                "Protocol": None,
                "TCP Flags": None  # we'll fill this in later if it's TCP
            }

            if ip_info['Protocol'] == 6:  # TCP
                tcp_info = tcp_dissect(ip_info['Data'])
                log_data['Protocol'] = 'TCP'
                log_data['Destination Port'] = tcp_info['Destination Port']
                log_data['TCP Flags'] = "+".join([flag for flag, status in tcp_info['Flags'].items() if status])
                # print(f"{datetime.datetime.now().strftime('%H:%M:%S.%f')} TCP Packet -> Source Port: {tcp_info['Source Port']}, Destination Port: {tcp_info['Destination Port']}, Flags: {log_data['TCP Flags'].strip()}")
                # print("TCP Flags:")
                # for flag, status in tcp_info['Flags'].items():
                #     print(f"  {flag}: {'Set' if status else 'Not Set'}")
                # if tcp_info['Source Port'] == 80 or tcp_info['Destination Port'] == 80:
                #     http_info = parse_http(tcp_info['Payload'])
                #     if http_info:
                #         print(http_info['HTTP Data'][:100])

            if ip_info['Protocol'] == 17:  # UDP
                udp_info = udp_dissect(ip_info['Data'])
                # save the destination port to our log data structure
                log_data['Protocol'] = 'UDP'
                log_data['Destination Port'] = udp_info['Destination Port']
                # print(f"{datetime.datetime.now().strftime('%H:%M:%S.%f')} UDP Packet -> Source Port: {udp_info['Source Port']}, Destination Port: {udp_info['Destination Port']}")
                if udp_info['Source Port'] == 53 or udp_info['Destination Port'] == 53:
                    dns_info = parse_dns(udp_info['Payload'])
                    if dns_info:
                        for key, value in dns_info.items():
                            print(f"{key}: {value}")

            if ip_info['Protocol'] == 1:  # ICMP
                icmp_info = icmp_dissect(ip_info['Data'])
                log_data['Protocol'] = 'ICMP'
                # we'll log the ICMP type in the TCP Flags column of our CSV for simplicity
                log_data['TCP Flags'] = icmp_info['Type']
                # print(f"{datetime.datetime.now().strftime('%H:%M:%S.%f')} ICMP Packet -> Type: {icmp_info['Type']}, Code: {icmp_info['Code']}, Checksum: {icmp_info['Checksum']}")

            # log the packet to our in-memory history and potentially dump to file
            log_packet(log_data)

            # if we've already alerted on this IP, skip the rest of the loop
            if log_data['Source IP'] in already_alerted_ips:
                continue

            # check if they're exceeding 50 packets per second in the past second
            current_time = time.time()
            # look for ICMP ping or TCP SYN
            if (log_data['Protocol'] == 'ICMP' and log_data['TCP Flags'] == 8) or (log_data['Protocol'] == 'TCP' and "SYN" in log_data['TCP Flags']):
                threshold = 50 if log_data['Protocol'] == 'ICMP' else 100
                source_ip = log_data['Source IP']
                if source_ip not in three_seconds:
                    three_seconds[source_ip] = []
                three_seconds[source_ip].append(current_time)

                one_second = [timestamp for timestamp in three_seconds[source_ip] if current_time - timestamp <= 1]
                if len(one_second) > threshold:
                    # don't print more than 4 messages per second
                    if current_time - last_print_time >= .25:
                        print(f"{source_ip} is exceeding {threshold} packets per second in the past second with {len(one_second)} packets")
                        last_print_time = current_time
                    # now check if they're exceeding 50 packets per second in the past 3 seconds
                    two_seconds = [timestamp for timestamp in three_seconds[source_ip] if current_time - timestamp <= 2 and current_time - timestamp >= 1]
                    this_three_seconds = [timestamp for timestamp in three_seconds[source_ip] if current_time - timestamp <= 3 and current_time - timestamp >= 2]
                    # if the attack lasts 3 seconds or if they've already been in the 30 minute window, alert
                    if (len(two_seconds) >= threshold and len(this_three_seconds) >= threshold):
                        print(f"{source_ip} is exceeding {threshold} packets per second in the past 3 seconds with {len(three_seconds[source_ip])} packets")
                        print(f"{datetime.datetime.now().strftime('%H:%M:%S.%f')} !!!! ALERT !!!!! {source_ip} is performing an {"ICMP" if log_data['Protocol'] == 'ICMP' else "SYN"} flood attack")
                        print(f"{datetime.datetime.now().strftime('%H:%M:%S.%f')} Rate in past second: {len(one_second)} packets per second")
                        already_alerted_ips.add(source_ip)
                    elif source_ip in thirty_minutes:
                        print(f"{source_ip} is exceeding {threshold} packets per second in the past 3 seconds with {len(three_seconds[source_ip])} packets")
                        print(f"{datetime.datetime.now().strftime('%H:%M:%S.%f')} !!!! ALERT !!!!! {source_ip} is performing an {"ICMP" if log_data['Protocol'] == 'ICMP' else "SYN"} flood attack")
                        print(f"{datetime.datetime.now().strftime('%H:%M:%S.%f')} Rate in past second: {len(one_second)} packets per second")
                        already_alerted_ips.add(source_ip)
                    else:
                        # store this offense in the 30 minute window
                        thirty_minutes[source_ip] = current_time



if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt as e:
        pass
