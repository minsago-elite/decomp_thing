"""Start the fixture nginx with a single inherited host socket and private loopback."""
import os
import socket
import sys


def main():
    if os.geteuid() == 0:
        sys.exit("Run the private nginx fixture as an unprivileged service owner")
    port, nginx, prefix = sys.argv[1:]
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", int(port)))
    listener.listen()
    listener.setblocking(False)
    listener.set_inheritable(True)
    # nginx's binary-upgrade protocol accepts an existing listening descriptor.
    os.environ["NGINX"] = f"{listener.fileno()};"
    print("fixture: creating namespaces", file=sys.stderr, flush=True)
    os.execvp("unshare", [
        "unshare", "--user", "--map-root-user", "--net", "/bin/sh", "-ec",
        'echo "fixture: bringing up loopback" >&2\n'
        'ip link set lo up\n'
        'echo "fixture: starting nginx" >&2\n'
        'exec "$@"', "fixture",
        nginx, "-e", "stderr", "-p", prefix, "-c", "nginx.conf",
    ])


if __name__ == "__main__":
    main()
