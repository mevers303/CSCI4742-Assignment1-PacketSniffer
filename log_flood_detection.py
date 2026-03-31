import argparse
import csv
from collections import deque


# GLOBALS
input_filename = None
packety_history = []
ip_addresses = {}
rate_threshold = 50  # packets per second
time_window = 30  # in minutes
already_alerted_ips = set()  # to avoid duplicate alerts for the same IP


def parse_arguments():
    global input_filename, rate_threshold, time_window
    parser = argparse.ArgumentParser(description='Scan log files for ICMP flood attacks')
    parser.add_argument('--filename', '-f', type=str, nargs='?', default='traffic_history.csv', help='The input log file to scan')
    parser.add_argument('--threshold', '-t', type=int, default=50, help='Rate threshold in packets per second')
    parser.add_argument('--window', '-w', type=int, default=30, help='Time window in minutes')
    args = parser.parse_args()
    input_filename = args.filename
    rate_threshold = args.threshold
    time_window = args.window


# function to load packet history from a CSV file
def load_packet_history():
    try:
        with open(input_filename, 'r') as f:
            reader = csv.DictReader(f)
            for row in reader:
                # convert timestamp back to float
                row['Timestamp'] = float(row['Timestamp'])
                # convert "None" to None
                row['TCP Flags/ICMP Type'] = None if row['TCP Flags/ICMP Type'] == 'None' else row['TCP Flags/ICMP Type']
                packety_history.append(row)
        print(f"Loaded {len(packety_history)} packets from {input_filename}")
    except FileNotFoundError:
        print(f"No existing packet history found at {input_filename}, exiting...")
        exit(1)


# a function that returns the number of packets in the last second given a list of timestamps
def get_rate(timestamps):
    most_recent = timestamps[-1]
    previous_second = [timestamp for timestamp in timestamps if most_recent - timestamp <= 1]
    return len(previous_second)


# look for any rate violation in the history
def check_for_rate_violations(timestamps):
    global rate_threshold

    # remove the last 3 seconds of timestamps
    timestamps = [timestamp for timestamp in timestamps if timestamps[-1] - timestamp <= 3]

    for i, timestamp in enumerate(timestamps):
        if get_rate(timestamps[:i+1]) > rate_threshold:
            print(f"Historic rate violation detected")
            return True
    
    # no violations found
    return False



# scan a log file for ICMP flood attacks
# rate is packets per second, time_window is in minutes
def scan_logs_for_flood():
    global rate_threshold
    global time_window

    # iterate through packet history
    for i, packet in enumerate(packety_history):

        # if it's an ICMP packet and the TCP Flags column (where we log ICMP type) is 8 (Echo Request) or a SYN packet
        if (packet['Protocol'] == 'ICMP' and packet['TCP Flags/ICMP Type'] == '8') or (packet['Protocol'] == 'TCP' and "SYN" in packet['TCP Flags/ICMP Type']):
            source_ip = packet['Source IP']
            timestamp = packet['Timestamp']

            if packet['Protocol'] == 'TCP' and "SYN" in packet['TCP Flags/ICMP Type']:
                rate_threshold *= 2  # higher threshold for SYN packets

            # if we haven't seen this IP before, add it to our dictionary with an empty list
            if source_ip not in ip_addresses:
                ip_addresses[source_ip] = []
            this_ip_timestamps = ip_addresses[source_ip]

            # skip IP's we've already alerted on
            if source_ip in already_alerted_ips:
                continue

            # add the timestamp of this packet to the list for this IP
            this_ip_timestamps.append(timestamp)

            # now we're going to keep only the timestamps that are within our time window and check the rate
            
            # first, remove timestamps that are older than our time window
            while timestamp - this_ip_timestamps[0] > time_window * 60:
                this_ip_timestamps.pop(0)

            # second, check if they exceeded our rate threshold in the current time window
            current_rate = get_rate(this_ip_timestamps)
            if current_rate > rate_threshold:
                print(f"{source_ip} is exceeding {rate_threshold} packets per second with a current rate of {current_rate} packets per second")
                # now check if they have exceeded the rate threshold for the past 3 seconds
                second2 = [t for t in this_ip_timestamps if timestamp - t <= 2 and timestamp - t >= 1]
                second3 = [t for t in this_ip_timestamps if timestamp - t <= 3 and timestamp - t >= 2]
                if len(second2) > rate_threshold and len(second3) > rate_threshold:
                    print(f"{source_ip} is exceeding {rate_threshold} packets per second for the past 3 seconds")
                    # look for a violation in the past 30 minutes
                    if check_for_rate_violations(this_ip_timestamps):
                        print(f"!!!! ALERT !!!!! {source_ip} is performing an {"ICMP" if packet['Protocol'] == 'ICMP' else "SYN"} flood attack")
                        already_alerted_ips.add(source_ip)



def main():
    parse_arguments()
    load_packet_history()
    scan_logs_for_flood()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt as e:
        pass
