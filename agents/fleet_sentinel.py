"""Fleet Sentinel live-vital checks for Othrys services.

The privacy vital is deliberately validated as a local route: a transient
billing response from the public legal host must not turn into a payment flow
or compromise the zero-tracking, Closed-Valve policy.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Mapping
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


@dataclass(frozen=True)
class Vital:
    name: str
    url: str


@dataclass(frozen=True)
class VitalResult:
    name: str
    url: str
    ok: bool
    status: int | None
    detail: str = ""


class FleetSentinel:
    """Checks configured public service vitals without enabling tracking."""

    def __init__(
        self,
        vitals: Mapping[str, str] | None = None,
        *,
        timeout: float = 10.0,
        opener: Callable = urlopen,
    ) -> None:
        self.vitals = dict(
            vitals
            or {
                "privacy": "https://othrys.be/legal/privacy",
            }
        )
        self.timeout = timeout
        self.opener = opener

    def check(self, name: str) -> VitalResult:
        url = self.vitals[name]
        # Request no cookies and never follow a response into an unrelated host.
        request = Request(
            url,
            headers={
                "User-Agent": "OTHRYS-Fleet-Sentinel/1.0",
                "Accept": "text/html,application/xhtml+xml",
                "Cache-Control": "no-cache",
            },
            method="GET",
        )
        try:
            response = self.opener(request, timeout=self.timeout)
            try:
                status = getattr(response, "status", None) or response.getcode()
                body = response.read(65536)
                if isinstance(body, bytes):
                    body = body.decode("utf-8", errors="replace")
                ok = 200 <= status < 300 and bool(body.strip())
                return VitalResult(
                    name, url, ok, status,
                    "" if ok else "empty or unsuccessful response",
                )
            finally:
                close = getattr(response, "close", None)
                if close:
                    close()
        except HTTPError as error:
            # 402 is a failed live vital, not a reason to attempt payment.
            return VitalResult(name, url, False, error.code, "HTTP error")
        except (URLError, TimeoutError, OSError) as error:
            return VitalResult(name, url, False, None, str(error))

    def check_all(self) -> list[VitalResult]:
        return [self.check(name) for name in self.vitals]


def main() -> int:
    """Run configured checks and provide a conventional process exit status."""
    sentinel = FleetSentinel()
    results = sentinel.check_all()
    for result in results:
        state = "OK" if result.ok else "FAIL"
        suffix = f" ({result.status})" if result.status is not None else ""
        print(f"{state} {result.name}: {result.url}{suffix}")
    return 0 if all(result.ok for result in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
