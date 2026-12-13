#!/usr/bin/env python3
import argparse
import http.server

parser = argparse.ArgumentParser()
parser.add_argument("--root", required=True)
args = parser.parse_args()
http.server.ThreadingHTTPServer(
    ("127.0.0.1", 18084),
    lambda *handler_args, **kwargs: http.server.SimpleHTTPRequestHandler(
        *handler_args, directory=args.root, **kwargs)).serve_forever()
