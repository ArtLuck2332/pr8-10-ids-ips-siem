"""Write deterministic, entirely synthetic offline PCAPs. Never sends packets."""
import struct, socket, pathlib, sys

def checksum(data):
    if len(data)%2: data+=b'\0'
    total=sum(struct.unpack('!%dH'%(len(data)//2),data))
    while total>>16: total=(total&65535)+(total>>16)
    return (~total)&65535

def packet(src, sport, dport, seq):
    s=socket.inet_aton(src); d=socket.inet_aton('198.51.100.10')
    tcp=struct.pack('!HHIIBBHHH',sport,dport,seq,0,0x50,2,64240,0,0)
    ck=checksum(s+d+struct.pack('!BBH',0,6,len(tcp))+tcp)
    tcp=tcp[:16]+struct.pack('!H',ck)+tcp[18:]
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,40,seq,0,64,6,0,s,d)
    ip=ip[:10]+struct.pack('!H',checksum(ip))+ip[12:]
    return bytes.fromhex('0200000000020200000000010800')+ip+tcp

def write(path, ports, source):
    with path.open('wb') as f:
        f.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
        for i,p in enumerate(ports):
            frame=packet(source,40000+i,p,i+1)
            f.write(struct.pack('<IIII',1700000000,i*100000,len(frame),len(frame))+frame)

if __name__=='__main__':
    root=pathlib.Path(sys.argv[1]); root.mkdir(parents=True,exist_ok=True)
    write(root/'synthetic-scan.pcap',list(range(8100,8112)),'192.0.2.11')
    write(root/'synthetic-syn-burst.pcap',[8080]*12,'192.0.2.12')
    write(root/'synthetic-low-volume.pcap',[8080]*2,'192.0.2.13')
    print('Offline fixtures: 12, 12 and 2 synthetic SYN frames; no transmission.')
