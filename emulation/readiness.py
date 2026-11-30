"""Deterministic, repeated service acceptance independent of model adaptation."""

import http.client
import json
import time

from .adaptation import append_event, health


class ReadinessMonitor:
    def __init__(self, config, report, host, clock=time.monotonic):
        self.config = config
        self.report = report
        self.host = host
        self.clock = clock
        self.since = None
        self.ready_once = False

    def reset(self):
        """Require a fresh observation window after adaptation or recovery."""
        self.since = None

    def _http(self, probe):
        port = probe["port"] if self.config["network"] == "tap" else self.config["http_port"]
        url = f"http://{self.host}:{port}{probe['path']}"
        connection = http.client.HTTPConnection(self.host, port, timeout=10)
        evidence = {"time": time.time(), "url": url, "status": None}
        try:
            connection.request("GET", probe["path"])
            response = connection.getresponse()
            evidence.update(status=response.status, headers=response.getheaders(),
                            body_prefix=response.read(4096).decode(errors="replace"))
        except (OSError, http.client.HTTPException) as error:
            evidence.update(status=None, error=str(error))
        finally:
            connection.close()
        temporary = self.report / "http.tmp"
        temporary.write_text(json.dumps(evidence, indent=2, ensure_ascii=True) + "\n")
        temporary.replace(self.report / "http.json")
        return evidence

    def sample(self, guest):
        processes = self.config.get("expect_process", [])
        ports = self.config.get("expect_port", [])
        probe = self.config["profile"].get("http_probe")
        measurement = health(guest, processes, ports)
        failures = list(measurement["failures"])
        criteria = {"processes": list(processes), "tcp_ports": list(ports), "http": probe}
        http_url = None
        http_status = None
        if probe:
            evidence = self._http(probe)
            if evidence.get("error"):
                failures.append("HTTP probe failed: " + evidence["error"])
            else:
                http_url, http_status = evidence["url"], evidence["status"]
        if not (processes or ports or probe):
            failures.append("No service acceptance criteria configured; specify a process, TCP port or HTTP probe")
        now = self.clock()
        healthy = not failures
        if healthy:
            if self.since is None:
                self.since = now
        else:
            self.since = None
        stable = max(0, now - self.since) if self.since is not None else 0
        required = self.config.get("observe_seconds", 60)
        ready = healthy and stable >= required
        if ready:
            self.ready_once = True
        state = "READY" if ready else ("DEGRADED" if self.ready_once else "WAITING_ADAPTATION")
        reason = ("Service acceptance checks passed the observation window" if ready else
                  "; ".join(failures) if failures else
                  f"Service checks currently pass; observing stability ({stable:.1f}/{required} seconds)")
        readiness = {"ok": ready, "healthy": healthy, "failures": failures, "criteria": criteria,
                     "stable_seconds": stable, "required_seconds": required, "reason": reason,
                     "observations": measurement["observations"]}
        result = {"state": state, "readiness": readiness, "http": http_url,
                  "http_status": http_status, "health_failures": failures}
        append_event(self.report, "readiness.jsonl", {"time": time.time(), **result})
        return result
