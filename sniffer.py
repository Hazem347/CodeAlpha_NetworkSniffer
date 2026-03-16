from scapy.all import sniff, IP, TCP, UDP, Raw

def process_packet(packet):
    print("\n--- New Packet Captured ---")

    # Check if IP layer exists
    if packet.haslayer(IP):
        ip_layer = packet[IP]
        print(f"Source IP: {ip_layer.src}")
        print(f"Destination IP: {ip_layer.dst}")

    # Check for TCP
    if packet.haslayer(TCP):
        tcp_layer = packet[TCP]
        print(f"Protocol: TCP")
        print(f"Source Port: {tcp_layer.sport}")
        print(f"Destination Port: {tcp_layer.dport}")

    # Check for UDP
    elif packet.haslayer(UDP):
        udp_layer = packet[UDP]
        print(f"Protocol: UDP")
        print(f"Source Port: {udp_layer.sport}")
        print(f"Destination Port: {udp_layer.dport}")

    # Payload
    if packet.haslayer(Raw):
      raw_data = packet[Raw].load
      try:
        print("Payload (Readable):", raw_data.decode('utf-8'))
      except:
        print("Payload (Hex):", raw_data.hex())

def start_sniffing():
    print("Starting network sniffer... Press Ctrl+C to stop.")
    sniff(prn=process_packet, store=False)

if __name__ == "__main__":
    start_sniffing()