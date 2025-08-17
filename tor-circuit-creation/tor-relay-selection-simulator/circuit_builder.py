import subprocess
import stem.control

TOR_CONTROL_PORT = 9051
TIMEOUT = 30

def build_and_verify_circuit(circuit_relays):
    verify_web_browsing = False
    verify_file_downloading = False

    print("Connecting to Tor control port...")
    with stem.control.Controller.from_port(port=TOR_CONTROL_PORT) as controller:
        controller.authenticate()
        print("Authenticated with Tor control port.")

        circuit_id = controller.new_circuit([relay.fingerprint for relay in circuit_relays], await_build=True, timeout=30)
        print(f"Circuit built with ID: {circuit_id}")

        controller.set_conf("__LeaveStreamsUnattached", "1")
        print("Waiting for a new stream...")

        # Wait for a stream and attach it
        attached = False
        def attach_stream(stream):
            nonlocal attached
            if stream.status == 'NEW':
                print(f"Attaching stream {stream.id} to circuit {circuit_id}")
                controller.attach_stream(stream.id, circuit_id)
                attached = True

        controller.add_event_listener(attach_stream, stem.control.EventType.STREAM)
        
        firefox_cmd = [
            "firefox", 
            "-P \"TorProxyProfile\"", 
            "https://check.torproject.org"
        ]
        subprocess.Popen(firefox_cmd)

        input("Press any key to exit the Tor circuit")

        controller.close_circuit(circuit_id)
        controller.remove_event_listener(attach_stream)
        controller.reset_conf("__LeaveStreamsUnattached")
