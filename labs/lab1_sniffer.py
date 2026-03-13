from scapy.all import sniff, IP, ICMP

def analyze_packet(packet):

    if packet.haslayer(IP):
        src = packet[IP].src
        dst = packet[IP].dst

        print(f"[+] Packet detected: {src} -> {dst}")

    if packet.haslayer(ICMP):
        print("[!] ICMP Ping detected")

sniff(filter="ip", prn=analyze_packet, store=0)

