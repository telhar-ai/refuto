"""Readers must wait for a cooperating writer's committed append, not accept fragments."""
import concurrent.futures
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest

from core.evidence import (
    GENESIS, INTEGRA, MECANISMO_DE_BLOQUEO, _eslabon, _exclusivo,
    append_event, cabeza, ledger_path, read_events, verificar_cadena,
)


@unittest.skipUnless(MECANISMO_DE_BLOQUEO == "fcntl.flock", "requires POSIX flock")
class TestLedgerReadSnapshot(unittest.TestCase):
    def test_readers_wait_for_in_progress_append(self):
        readers = {
            "chain": lambda ws: verificar_cadena(ws),
            "events": lambda ws: read_events(ws),
            "head": lambda ws: cabeza(ws),
        }
        for name, read in readers.items():
            with self.subTest(reader=name), tempfile.TemporaryDirectory() as tmp:
                ws = Path(tmp)
                append_event(ws, {"kind": "fixture/start"})
                path = ledger_path(ws)
                previous = cabeza(ws)
                record = {"kind": "fixture/committed", "prev": previous}
                record["h"] = _eslabon(previous, record)
                raw = (json.dumps(record) + "\n").encode()
                partial, release, reading = (threading.Event() for _ in range(3))

                def write_in_two_parts():
                    with path.open("a+b") as stream, _exclusivo(stream) as locked:
                        if not locked:
                            raise AssertionError("writer lock was not acquired")
                        stream.write(raw[:19])
                        stream.flush()
                        os.fsync(stream.fileno())
                        partial.set()
                        if not release.wait(5):
                            raise AssertionError("test did not release writer")
                        stream.write(raw[19:])
                        stream.flush()
                        os.fsync(stream.fileno())

                def read_during_append():
                    reading.set()
                    return read(ws)

                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    writer = pool.submit(write_in_two_parts)
                    try:
                        self.assertTrue(partial.wait(3), "writer never reached partial append")
                        reader = pool.submit(read_during_append)
                        self.assertTrue(reading.wait(3), "reader did not start")
                        with self.assertRaises(concurrent.futures.TimeoutError):
                            reader.result(timeout=0.2)
                    finally:
                        release.set()
                        writer.result(timeout=3)
                    observed = reader.result(timeout=3)
                if name == "chain":
                    self.assertEqual(INTEGRA, observed["estado"])
                    self.assertEqual(2, observed["eventos"])
                elif name == "events":
                    self.assertEqual(["fixture/start", "fixture/committed"],
                                     [event["kind"] for event in observed])
                else:
                    self.assertNotEqual(GENESIS, observed)
                    self.assertEqual(record["h"], observed)

