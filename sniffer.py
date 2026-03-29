import socket
import struct
from collections import deque
import logging
import time

# GLOBALS

# deque to store 10 minutes of packets
packet_history = deque()
# timestamp of last file dump
last_dump_time = 0


# configuration for logging
logging.basicConfig(level=logging.DEBUG)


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



def process_ipv4_packet(ip_info):

    # well use the current timestamp a few times
    current_time = time.time()

    # add timestamp to the packet info
    ip_info['timestamp'] = current_time
    # add to packet history (memory)
    packet_history.append(ip_info)

    # if it's been more than 10 seconds, dump packets older than 10 minutes to file and clear from memory
    if current_time - last_dump_time > 10:  # 10 seconds

        # write to file
        with open('packet_history.csv', 'a') as f:
            for packet in packet_history:
                if current_time - packet["timestamp"] > 600:  # 10 minutes
                    f.write(f"{packet['timestamp']},{packet['Source IP']},{packet['Destination IP']},{packet['Protocol']}\n")
                else:
                    # we've found the point in the queue where packets are newer than 10 minutes, we can stop checking
                    break



def main():
    packets = socket.socket(socket.PF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    
    while True:
        raw_data, address = packets.recvfrom(65536)
        # print(raw_data)

        eth_info = ethernet_dissect(raw_data)
        print(f"Destination MAC: {eth_info['Destination MAC']}, Source MAC: {eth_info['Source MAC']}, Protocol: {eth_info['Protocol']}")

        if eth_info['Protocol'] == 8:  # IPv4

            # parse the IP header and extract protocol information
            ip_info = ipv4_dissect(eth_info['Data'])
            print(f"Source IP: {ip_info['Source IP']}, Destination IP: {ip_info['Destination IP']}, Protocol: {ip_info['Protocol']}")

            # if ip_info['Protocol'] == 6:  # TCP
            #     tcp_info = tcp_dissect(ip_info['Data'])
            #     # print(f"Source Port: {tcp_info['Source Port']}, Destination Port: {tcp_info['Destination Port']}")
            #     # print("TCP Flags:")
            #     # for flag, status in tcp_info['Flags'].items():
            #     #     print(f"  {flag}: {'Set' if status else 'Not Set'}")
            #     if tcp_info['Source Port'] == 80 or tcp_info['Destination Port'] == 80:
            #         http_info = parse_http(tcp_info['Payload'])
            #         if http_info:
            #             print(http_info['HTTP Data'][:100])

            if ip_info['Protocol'] == 17:  # UDP
                udp_info = udp_dissect(ip_info['Data'])
                print(f"UDP Packet!\nSource Port: {udp_info['Source Port']}, Destination Port: {udp_info['Destination Port']}")
                if udp_info['Source Port'] == 53 or udp_info['Destination Port'] == 53:
                    dns_info = parse_dns(udp_info['Payload'])
                    if dns_info:
                        for key, value in dns_info.items():
                            print(f"{key}: {value}")

            # if ip_info['Protocol'] == 1:  # ICMP
            #     icmp_info = icmp_dissect(ip_info['Data'])
            #     print(f"ICMP Type: {icmp_info['Type']}, Code: {icmp_info['Code']}, Checksum: {icmp_info['Checksum']}")



if __name__ == "__main__":
    main()
