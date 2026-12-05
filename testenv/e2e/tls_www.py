import http.server, ssl, sys
port=int(sys.argv[1]); cert=sys.argv[2]; key=sys.argv[3]
httpd=http.server.HTTPServer(('127.0.0.1',port), http.server.SimpleHTTPRequestHandler)
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert,key)
httpd.socket=ctx.wrap_socket(httpd.socket, server_side=True)
httpd.serve_forever()
