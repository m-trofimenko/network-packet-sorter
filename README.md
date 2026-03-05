# Network Packet Sorter

A small utility that reads packets from a pcap file and distributes them to
four handler outputs. Each handler runs in its own thread and writes a pcap
file containing the packets it receives.

## Install dependencies (Debian/Ubuntu)

```sh
sudo apt update
sudo apt install build-essential libpcap-dev
```

## Build

```sh
make
```

## Run

Process an offline pcap:

```sh
./packet_sorter input.pcap
```

or

```sh
./packet_sorter <directory containing .pcap files>
```

Enable verbose output:

```sh
./packet_sorter -v input.pcap
```

## Program outputs

- `ftp.pcap` — FTP control traffic (port 21)
- `ftp_data.pcap` — FTP data traffic (port 20 or passive ports discovered from PORT/PASV/EPSV)
- `tcp_clean.pcap` — TCP sessions with a proper 3-way handshake and an orderly close
- `other.pcap` — all other traffic
