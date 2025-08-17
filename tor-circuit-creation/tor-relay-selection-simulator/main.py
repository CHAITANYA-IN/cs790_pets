import sys
from consensus_fetcher import fetch_and_extract_latest_consensus
from relay_parser import parse_relays
from relay_selector import select_circuit
from circuit_builder import build_and_verify_circuit

DEFAULT_HOPS = 3

if __name__ == '__main__':
    dest_dir = sys.argv[1] if len(sys.argv) >= 2 else "./consensus_data"
    hops = int(sys.argv[2]) if len(sys.argv) >= 3 else DEFAULT_HOPS

    latest_file = fetch_and_extract_latest_consensus(dest_dir=dest_dir)
    if not latest_file:
        print("No consensus file available.")
        exit(1)

    with open(latest_file, 'r', encoding='utf-8', errors='ignore') as f:
        consensus_text = f.read()

    relays = parse_relays(consensus_text)
    circuit = select_circuit(relays, hops)

    print(f"\nSelected {hops}-hop circuit:")
    for idx, r in enumerate(circuit):
        print(f"Hop {idx+1}: {r.nickname} ({r.ip}:{r.orport}) [{', '.join(r.flags)}]")

    build_and_verify_circuit(circuit)