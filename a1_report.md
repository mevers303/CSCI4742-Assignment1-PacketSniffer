# Assignment 1
Mark Evers  
Student ID #810857406

## Implementation Details

- The packet sniffer works by keeping a dictionary of timestamps where the keys are the `Source IP` and the values are a array/list of timestamps (only the timestamps) of when all the packets arrived from each individual IP address.  This way, a server that receives lots of traffic from different IPs will not produce false positives.  
- Only ICMP Echo requests and TCP SYN packets are stored in these lists.  
- The dictionary stores all the packet timestamps that have arrived in a rolling 3 second window.  This is used for calculating the number of packets per second that have arrived.  
- There is a function called `refresh_windows()` that is responsible for removing timestamps that are older than 3 seconds. 
- When a new packet arrives, it iterates backwards through the timestamps and counts the number of timestamps that are one second old or younger.  If it counts more than the threshold allows (50 packets per second for ICMP Echo, 100 packets per second for SYN), then it continues iterating backwards to count the number of packets that arrived in seconds 2 and 3 to check if the packet rate was continuosly above the threshold for all 3 seconds.  Each second is counted individually (as opposed to 150 packets over 3 seconds).  This way if there was 2 seconds of silence followed by 150 packets in 1 second, it does not count.  The rate must be above the threshold for all three seconds.  
- If at any point the threshold is breached, the IP address is stored in a second dictionary.  This second dictionary is responsible for tracking all IPs that breached the threshold in the last 30 minutes.  
- If at any point an attack is sustained for 3 consequtive seconds or it breaches the threshold twice in 30 minutes, the alert is issued  
![Alert](./screenshots/alert.png)

<br >
<br >

- There is a second script that is specifically designed to search for attacks in the log file (a CSV file).  

- Packets are stored in the log file after 10 minutes in memory.
![Packets being store in the log file](./screenshots/logfile.png)

- It is not necessary to consult the log file to look for past offenses in the previous 30 minutes because of the second dictionary mentioned above.



## Testing Environment

- The attack environment is a virtual machine running `Linux kali 6.18.5+kali-amd64 #1 SMP PREEMPT_DYNAMIC Kali 6.18.5-1kali1 (2026-01-19) x86_64 GNU/Linux` on VirtualBox.
![Kali Linux](./screenshots/kali.png)

- The victim environment is `Metasploitable 2.6.24-16`
![Metaploit](./screenshots/metasploit.png)

- The virtual network is configured as a host only network:
![Network config](./screenshots/network.png)

- The attack tool was `hping3`.
  

## Explain how you executed attacks and captured traffic for analysis.

- To launch the packet sniffer, this is the command: `sudo python3 icmp_sniffer.py -o traffic_history.csv -i eth0`
![Sniffer command](./screenshots/sniffer.png)
- For ICMP Echo flooding the command used was `sudo hping3 -1 -i u1000 192.168.56.103`
![ICMP attack command](./screenshots/icmp.png)
- An ICMP Echo attack in action:
![ICMP attack](./screenshots/icmp_attack.png)

- For SYN flooding the command used was `sudo hping3 -S -p 80 -i u1000 192.168.56.103`
![SYN attack command](./screenshots/syn.png)
- For SYN flooding the command used was `sudo hping3 -S -p 80 -i u1000 192.168.56.103`
- An ICMP Echo attack in action:
![SYN attack](./screenshots/syn_attack.png)

NOTE: My script is named `icmp_sniffer.py` but it also does SYN flood detection.


## Test Results and Screenshots

- See above section


## Results and Analysis

- The flood detection is immediately responsive because it is checked when it receives every incoming packet.
- It kept 10 minutes worth of packets in memory and would dump older packets into the specified log file.
- There were no significate jumps in memory during usage and never froze or slowed down
