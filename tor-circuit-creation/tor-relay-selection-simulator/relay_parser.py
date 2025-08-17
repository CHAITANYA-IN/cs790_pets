from relay import Relay

def parse_relays(consensus_text):
    relays = []
    lines = consensus_text.splitlines()
    relay = None
    for line in lines:
        if line.startswith("r "):
            if relay:
                relays.append(relay)
            parts = line.strip().split()
            relay = Relay(parts[1], parts[2], parts[3], f"{parts[4]} {parts[5]}", parts[6], parts[7], parts[8])
        elif line.startswith("s ") and relay:
            relay.flags = line.strip().split()[1:]
        elif line.startswith("v ") and relay:
            relay.tor_version = line.strip().split()[1]
        elif line.startswith("pr ") and relay:
            protocols = line.strip().split()[1:]
            relay.protocols = dict(p.split('=') if '=' in p else (p, '') for p in protocols)
        elif line.startswith("w ") and relay:
            metrics = line.strip().split()[1:]
            for metric in metrics:
                key, value = metric.split("=", 1)
                if key == "BANDWIDTH":
                    relay.bandwidth = int(value)
                elif key == "UNMEASURED":
                    relay.unmeasured = int(value)
        elif line.startswith("p ") and relay:
            relay.exit_policy = line.strip()[2:]
    if relay:
        relays.append(relay)
    return relays