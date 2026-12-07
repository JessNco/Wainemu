#!/bin/sh
# Proves the namespace contain.sh uses has no network: every connection attempt must fail.
env -i PATH=/usr/bin:/bin unshare -n -r python3 -I -c '
import socket
ok = True
for host, port in [("127.0.0.1", 46293), ("1.1.1.1", 443), ("8.8.8.8", 53), ("pypi.org", 443)]:
    try:
        socket.create_connection((host, port), timeout=3)
        print(host, port, "CONNECTED"); ok = False
    except Exception as e:
        print(host, port, "fails:", e)
print("NO NETWORK" if ok else "NETWORK PRESENT - DO NOT RUN SAMPLES")
'
