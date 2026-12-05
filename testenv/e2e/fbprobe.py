import ssl,socket,sys
port=int(sys.argv[1])
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
try:
    with socket.create_connection(('127.0.0.1',port),6) as s, ctx.wrap_socket(s,server_hostname='localhost') as ss:
        ss.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        ss.settimeout(6)
        data=ss.recv(4096)
        print(data.split(b'\r\n')[0].decode(errors='replace'), len(data))
except Exception as e:
    print("ERR", e)
