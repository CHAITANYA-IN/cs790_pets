import random

def select_circuit(relays, hops=3):
    guards = [r for r in relays if r.has_flags(["Guard", "Running", "Valid", "Stable"]) and not r.has_flag("Exit")]
    middles = [r for r in relays if r.has_flags(["Running", "Valid", "Stable"])]
    exits = [r for r in relays if r.has_flags(["Exit", "Running", "Valid", "Stable"]) and not r.has_flag("Guard")]

    if not (guards and middles and exits):
        raise Exception("Not enough relays for a circuit")

    guard = random.choice(guards)
    exit = random.choice(exits)

    try:
        while(middles.remove(guard)): pass
        while(middles.remove(exit)): pass
    except ValueError:
        pass
    middle = random.sample(middles, hops - 2)

    return [guard, *middle, exit]
