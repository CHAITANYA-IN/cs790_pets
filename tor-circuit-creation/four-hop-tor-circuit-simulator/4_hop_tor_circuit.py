from stem.control import Controller, EventType
import time, subprocess

def main():
    with Controller.from_port(port=9051) as controller:
        controller.authenticate()
        controller.set_conf('__LeaveStreamsUnattached', '1')

        relays = [desc for desc in controller.get_network_statuses()]
        guard = [relay.fingerprint for relay in relays if 'Guard' in relay.flags][0]
        exit = [relay.fingerprint for relay in relays if 'Exit' in relay.flags][0]
        middles = [relay.fingerprint for relay in relays if 'Running' in relay.flags and relay.fingerprint not in [guard, exit]][:2]

        selected = [guard, *middles, exit]

        circuit_id = controller.new_circuit(selected, await_build=True, timeout=30)
        print(f"Created 4-hop circuit: {circuit_id} via:")
        for i, fp in enumerate(selected):
            desc = controller.get_network_status(fp)
            print(f"  Hop {i+1}: {desc.address} ({fp})")

        controller.set_conf("__LeaveStreamsUnattached", "1")

        def attach_stream(stream):
            if stream.status == 'NEW':
                print(f"Attaching stream {stream.id} to circuit {circuit_id}")
                controller.attach_stream(stream.id, circuit_id)

        controller.add_event_listener(attach_stream, EventType.STREAM)

        print("Waiting 3 seconds for test traffic...")
        time.sleep(3)

        firefox_cmd = [
            "firefox", 
            "-P \"TorProxyProfile\"", 
            "https://check.torproject.org"
        ]
        subprocess.Popen(firefox_cmd)

        print("[*] Browsing over the specified 4-hop Tor circuit.")

        input("Press Enter to exit and close connection...\n")

        print("[*] Tearing down the circuit...")
        controller.close_circuit(circuit_id)
        controller.remove_event_listener(attach_stream)
        controller.reset_conf("__LeaveStreamsUnattached")
        print("[+] Circuit closed but tor program is still running with restored settings.")


if __name__ == "__main__":
    main()
