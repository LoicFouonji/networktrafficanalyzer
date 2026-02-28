# Network Traffic Analyzer

This project analyzes NetFlow style CSV logs and surfaces suspicious network behavior.

It helps answer practical SOC questions fast: which hosts are talking the most, where port scanning might be happening, and whether periodic beacon traffic is present.

## What it detects

1. Top talkers by bytes sent
2. Port scan behavior from one source to many destination ports
3. Possible beaconing based on near-constant connection intervals
4. Unusual outbound destinations by volume

## Input format

CSV with headers:

`timestamp,src_ip,dst_ip,dst_port,protocol,bytes`

Timestamp format is ISO UTC like `2026-02-20T10:10:00Z`.

## Quick start

```bash
python3 src/cli.py --input samples/traffic.csv
```

## Run tests

```bash
python3 -m unittest discover -s tests -v
```

## Next improvements

1. Add PCAP ingest mode
2. Add geolocation enrichment for destinations
3. Add SIEM export format
