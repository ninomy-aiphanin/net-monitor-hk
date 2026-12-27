import ipaddress

import pytest

from netmon.events import ThreatMeter
from netmon.simulator import AUTO_SEQUENCE, SCENARIOS, Simulator

ALLOWED = [ipaddress.ip_network(n) for n in
           ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "192.168.100.0/24")]


def run(simulator, seconds, dt=0.1):
    events = []
    for i in range(round(seconds / dt)):
        events += simulator.step(i * dt, dt)
    return events


def test_only_reserved_addresses_are_used():
    for name in SCENARIOS:
        simulator = Simulator(1)
        simulator.set_mode(name)
        for event in run(simulator, 60):
            assert any(ipaddress.ip_address(event.source.ip) in n for n in ALLOWED)


def test_internal_sources_have_no_location():
    simulator = Simulator(1)
    simulator.set_mode("brute")
    events = run(simulator, 120)
    internal = [e for e in events if e.target == "lan"]
    assert internal
    assert all(e.source.lat is None for e in internal)
    assert all(e.source.lat is not None for e in events if e.target != "lan")


def test_same_seed_gives_same_events():
    assert run(Simulator(3), 30) == run(Simulator(3), 30)


def test_threat_rises_with_scenario_and_reaches_every_level():
    levels = []
    for name in ("calm", "scan", "web", "brute", "ddos"):
        simulator = Simulator(5)
        simulator.set_mode(name)
        run(simulator, 60)
        levels.append(simulator.meter.level)
    assert levels == [1, 2, 3, 4, 5]


def test_threat_falls_after_attacks_stop():
    simulator = Simulator(5)
    simulator.set_mode("ddos")
    run(simulator, 30)
    peak = simulator.meter.score
    simulator.meter.advance(60)
    assert simulator.meter.score < peak / 2


def test_auto_mode_visits_every_scenario_and_loops():
    simulator, seen = Simulator(1), []
    for i in range(sum(s for _, s in AUTO_SEQUENCE) + 5):
        simulator.step(i, 1.0)
        if not seen or seen[-1] != simulator.scenario:
            seen.append(simulator.scenario)
    assert seen == [*(n for n, _ in AUTO_SEQUENCE), "calm"]


def test_unknown_scenario_is_rejected():
    with pytest.raises(ValueError):
        Simulator().set_mode("nope")


def test_empty_meter_is_calm():
    assert (ThreatMeter().score, ThreatMeter().level) == (0, 1)
