import socket, threading,queue
from capture_engine import CaptureEngine
from packet_processor import PacketProccesator

def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(("8.8.8.8", 80))
    ip = s.getsockname()[0]
    s.close()
    return ip

LOCAL_IP = get_local_ip()

pkts = queue.Queue()
http_packets =queue.Queue()

def printer():
    while True:
        data = http_packets.get()
        print("data: ",data)

if __name__ == "__main__":
    try:
        capture_engine = CaptureEngine()
        capture_engine.set_LOCAL_IP(LOCAL_IP)
        capture_engine.set_queue(pkts)
        capture_thread = threading.Thread(
            target=capture_engine.capture,
            daemon=True
        )
        capture_thread.start()
            
        packet_processator = PacketProccesator()
        packet_processator.set_http_queue(http_packets)
        packet_processator.set_LOCAL_IP(LOCAL_IP)
        packet_processator.set_pkts(pkts)
        procces_thread = threading.Thread(
            target=packet_processator.process,
            daemon=True
        ).start()
        
        printer()
        capture_thread.join()
        procces_thread.join()
    except ValueError as e:
        print("value error ",e);
    except Exception:
        print("generic excpet")
    


   


