#!/usr/bin/env python3
"""NetWatch 3.5 — monitor ICMP IPv4, traceroute avançado e TCP Ping. Python 3.10+, sem pip."""
from __future__ import annotations

import csv
import errno
import select
import socket
import ctypes
import struct
import heapq
from itertools import count
from collections import deque
from array import array
import ipaddress
import locale
import math
import os
import platform
import queue
import re
import shutil
import subprocess
import threading
import time
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

MAX_HOSTS = 8192
MAX_PRIORITY_IPS = 512
MAX_RATE = 2000
DEFAULT_CONFIRM_FAILURES = 3
DEFAULT_RATE = 150
DEFAULT_DISCOVERY = 10.0
RETRY_DELAY = 0.75
# Protege o destino ICMP; TTLs que comprovadamente expiraram em outro IP
# podem ser amostrados mais rapidamente, sem concorrência para o mesmo destino.
TRACE_TARGET_GAP = 1.0
TRACE_TRANSIT_GAP = 0.12
TRACE_DEFAULT_ATTEMPTS = 1
TRACE_DEFAULT_INTERVAL = 1.0
SYSTEM = platform.system()
PING_CMD = shutil.which("ping")
RTT_RE = re.compile(r"(?:time|tempo|tiempo|temps|zeit|duration|durata)\s*([=<])\s*(\d+(?:[.,]\d+)?)\s*ms", re.I)
TTL_RE = re.compile(r"\bttl\s*=\s*\d+", re.I)


def parse_targets(value: str) -> list[str]:
    """Aceita IPs e CIDRs IPv4 separados por espaço, vírgula ou ponto e vírgula."""
    hosts = set()
    for token in re.split(r"[\s,;]+", value.strip()):
        if not token:
            continue
        network = ipaddress.ip_network(token, strict=False)
        if network.version != 4:
            raise ValueError("Informe apenas endereços ou redes IPv4.")
        count = network.num_addresses - (2 if network.prefixlen <= 30 else 0)
        if count > MAX_HOSTS:
            raise ValueError(f"Limite por sessão: {MAX_HOSTS} IPs.")
        hosts.update(network.hosts())
        if len(hosts) > MAX_HOSTS:
            raise ValueError(f"Limite por sessão: {MAX_HOSTS} IPs.")
    if not hosts:
        raise ValueError("Informe pelo menos um IP ou uma rede CIDR.")
    return [str(ip) for ip in sorted(hosts)]


def wall_now() -> datetime:
    return datetime.now().astimezone()


def timestamp(dt: datetime | None) -> str:
    return dt.isoformat(sep=" ", timespec="seconds") if dt else ""


def duration(seconds: float | None) -> str:
    if seconds is None:
        return ""
    s = max(0, int(seconds))
    h, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    return f"{h:02d}:{m:02d}:{s:02d}"


def decimal(value: float | None) -> str:
    return "" if value is None else f"{value:.2f}".replace(".", ",")


@dataclass
class Probe:
    ip: str
    ok: bool
    latency: float | None
    wall: datetime
    mono: float
    error: str = ""
    reason: str = ""


def interpret_ping(output: str, returncode: int) -> tuple[bool, float | None]:
    # Windows pode retornar exit code 0 até para "Host de destino inacessível".
    # Exigir TTL de uma resposta de eco evita classificar isso como ONLINE.
    if returncode != 0 or not TTL_RE.search(output):
        return False, None
    match = RTT_RE.search(output)
    if not match:
        return True, None
    value = float(match.group(2).replace(",", "."))
    # Windows informa apenas "<1 ms"; guardar 0,5 ms como aproximação.
    return True, value / 2 if match.group(1) == "<" else value


def probe(ip: str, timeout_ms: int) -> Probe:
    if SYSTEM == "Windows":
        args = [PING_CMD or "ping", "-4", "-n", "1", "-w", str(timeout_ms), ip]
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    elif SYSTEM == "Darwin":
        args = [PING_CMD or "ping", "-n", "-c", "1", "-W", str(timeout_ms), ip]
        flags = 0
    else:
        args = [PING_CMD or "ping", "-n", "-c", "1", "-W", f"{timeout_ms / 1000:.3f}", ip]
        flags = 0
    try:
        proc = subprocess.run(
            args, capture_output=True, timeout=timeout_ms / 1000 + 1.5,
            creationflags=flags,
        )
        output = proc.stdout.decode(locale.getpreferredencoding(False), errors="replace")
        ok, latency = interpret_ping(output, proc.returncode)
        # Erros locais (permissão, opção inválida, sockets) não são perda de ICMP.
        if proc.returncode >= 2 and SYSTEM != "Windows":
            err = proc.stderr.decode(errors="replace").strip() or "Falha ao executar ping"
            return Probe(ip, False, None, wall_now(), time.monotonic(), err[:250])
        if not ok and SYSTEM == "Windows":
            lower = output.casefold()
            if any(term in lower for term in ("general failure", "falha geral", "transmit failed",
                                             "falha na transmissão", "falha ao transmitir",
                                             "access is denied", "acesso negado")):
                return Probe(ip, False, None, wall_now(), time.monotonic(),
                             "Falha local do ping", output.strip()[:150])
        return Probe(ip, ok, latency, wall_now(), time.monotonic(),
                     reason="" if ok else "Sem resposta ICMP")
    except subprocess.TimeoutExpired:
        # O timeout do processo não é evidência de perda na rede.
        return Probe(ip, False, None, wall_now(), time.monotonic(), "Processo ping excedeu o tempo limite")
    except OSError as exc:
        return Probe(ip, False, None, wall_now(), time.monotonic(), str(exc))


@dataclass
class Event:
    ip: str
    kind: str
    wall: datetime
    outage_seconds: float | None = None
    first_failure: datetime | None = None
    failed_checks: int | None = None


class PingHistory:
    """Anel compacto de 100 RTTs (double), sem tupla/float por amostra."""
    __slots__ = ("_data", "_next")
    maxlen = 100

    def __init__(self):
        self._data = array("d")
        self._next = 0

    def append(self, item):
        ok, latency = item
        value = (-math.inf if not ok else math.nan if latency is None else float(latency))
        if len(self._data) < self.maxlen:
            self._data.append(value)
        else:
            self._data[self._next] = value
            self._next = (self._next+1) % self.maxlen

    def __len__(self):
        return len(self._data)

    def __iter__(self):
        n = len(self._data)
        for i in range(n):
            value = self._data[(self._next+i) % n]
            yield (False, None) if value == -math.inf else (True, None if math.isnan(value) else value)


@dataclass(slots=True)
class Host:
    ip: str
    sent: int = 0
    received: int = 0
    last_ok: bool | None = None
    last_latency: float | None = None
    latency_sum: float = 0.0
    latency_count: int = 0
    min_latency: float | None = None
    max_latency: float | None = None
    last_response: datetime | None = None
    last_check: datetime | None = None
    down_at: datetime | None = None
    down_mono: float | None = None
    confirmed_at: datetime | None = None
    outages: int = 0
    total_outage: float = 0.0
    error: str = ""
    last_reason: str = ""
    consecutive_losses: int = 0
    first_miss_at: datetime | None = None
    first_miss_mono: float | None = None
    unconfirmed_losses: int = 0
    monitor_errors: int = 0
    history: PingHistory = field(default_factory=PingHistory)

    @property
    def state(self) -> str:
        if self.error:
            return "ERRO"
        if self.last_ok is None:
            return "AGUARDANDO"
        if self.down_mono is not None:
            return "CAIU"
        if self.last_ok:
            return "ONLINE"
        return "VALIDANDO" if self.received else "SEM RESPOSTA"

    @property
    def loss(self) -> float | None:
        return 100 * (self.sent - self.received) / self.sent if self.sent else None

    @property
    def average(self) -> float | None:
        return self.latency_sum / self.latency_count if self.latency_count else None

    def outage(self, now: float) -> float | None:
        return max(0, now - self.down_mono) if self.down_mono is not None else None

    def reset_candidate(self):
        self.consecutive_losses = 0
        self.first_miss_at = None
        self.first_miss_mono = None

    def apply(self, result: Probe, confirm_failures: int = DEFAULT_CONFIRM_FAILURES) -> Event | None:
        """Perdas são amostras; apenas uma sequência válida confirma queda."""
        self.last_check = result.wall
        self.error = result.error
        self.last_reason = result.reason
        if result.error:
            # Um erro de execução local quebra a sequência de confirmação,
            # não é resposta ICMP e nunca gera evento de queda.
            self.monitor_errors += 1
            self.reset_candidate()
            return None
        previous = self.last_ok
        known = self.received > 0
        self.sent += 1
        self.history.append((result.ok, result.latency))
        self.last_ok = result.ok
        self.last_latency = result.latency if result.ok else None
        if result.ok:
            candidate_losses = self.consecutive_losses
            self.reset_candidate()
            self.received += 1
            self.last_response = result.wall
            if result.latency is not None:
                rtt = result.latency
                self.latency_count += 1
                self.latency_sum += rtt
                self.min_latency = rtt if self.min_latency is None else min(self.min_latency, rtt)
                self.max_latency = rtt if self.max_latency is None else max(self.max_latency, rtt)
            if self.down_mono is not None:
                elapsed = max(0, result.mono - self.down_mono)
                started = self.down_at
                self.total_outage += elapsed
                self.down_at = None
                self.down_mono = None
                self.confirmed_at = None
                return Event(self.ip, "RECUPERADO", result.wall, elapsed, started)
            if known:
                self.unconfirmed_losses += candidate_losses
            elif previous is False:
                return Event(self.ip, "DETECTADO", result.wall)
            return None

        # IPs que nunca responderam permanecem SEM RESPOSTA.
        if not known:
            return None
        # Uma recuperação precisa de uma resposta válida, não de erro local.
        if self.down_mono is not None:
            return None
        if self.consecutive_losses == 0:
            self.first_miss_at = result.wall
            self.first_miss_mono = result.mono
        self.consecutive_losses += 1
        if self.consecutive_losses >= confirm_failures:
            self.outages += 1
            self.down_at = self.first_miss_at
            self.down_mono = self.first_miss_mono
            self.confirmed_at = result.wall
            count_failures = self.consecutive_losses
            self.reset_candidate()
            return Event(self.ip, "QUEDA", result.wall, first_failure=self.down_at,
                         failed_checks=count_failures)
        return None


# IP Helper API: IcmpSendEcho returns an ICMP_ECHO_REPLY; the first three
# ULONG fields (address/status/RTT) have identical offsets on x86 and x64.
# https://learn.microsoft.com/windows/win32/api/icmpapi/nf-icmpapi-icmpsendecho
# https://learn.microsoft.com/windows/win32/api/ipexport/ns-ipexport-icmp_echo_reply
NO_REPLY = frozenset({11002, 11003, 11004, 11005, 11009, 11010, 11012,
                      11013, 11014, 11015, 11016, 11018})


def native_result(ip, status, rtt=None):
    error = "" if status == 0 or status in NO_REPLY else f"Windows ICMP: código {status}"
    reason = "" if status == 0 else ("Timeout ICMP" if status == 11010 else f"ICMP código {status}")
    return Probe(ip, status == 0, float(rtt) if status == 0 and rtt is not None else None,
                 wall_now(), time.monotonic(), error, reason)


class NativeICMP:
    """Um handle de ICMP e dois buffers reutilizáveis por thread."""
    name = "ICMP nativo • Windows"
    max_workers = 256

    def __init__(self):
        self.dll = ctypes.WinDLL("iphlpapi.dll", use_last_error=True)
        self.create = self.dll.IcmpCreateFile
        self.create.argtypes = []
        self.create.restype = ctypes.c_void_p
        self.close_handle = self.dll.IcmpCloseHandle
        self.close_handle.argtypes = [ctypes.c_void_p]
        self.close_handle.restype = ctypes.c_int
        self.send = self.dll.IcmpSendEcho
        self.send.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint16,
                              ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32]
        self.send.restype = ctypes.c_uint32
        self.invalid = ctypes.c_void_p(-1).value
        self.local = threading.local()
        self.handles = []
        self.lock = threading.Lock()
        # Verifica a API antes de começar; se indisponível, usa ping do sistema.
        handle = self.open()
        self.close_handle(handle)

    def open(self):
        handle = self.create()
        if not handle or handle == self.invalid:
            raise OSError(ctypes.get_last_error(), "IcmpCreateFile falhou")
        return handle

    def probe(self, ip, timeout_ms):
        try:
            if not hasattr(self.local, "handle"):
                handle = self.open()
                with self.lock:
                    self.handles.append(handle)
                self.local.handle = handle
                self.local.payload = ctypes.create_string_buffer(b"NetWatch ICMP monitor 0123456789", 32)
                # Suficiente para ICMP_ECHO_REPLY em ambas as arquiteturas,
                # dados de 32 bytes e os 8 bytes extras de erros ICMP.
                self.local.reply = ctypes.create_string_buffer(80 if ctypes.sizeof(ctypes.c_void_p) == 8 else 68)
            reply = self.local.reply
            ctypes.memset(reply, 0, len(reply))
            destination = int.from_bytes(ipaddress.IPv4Address(ip).packed, "little")
            ctypes.set_last_error(0)
            count = self.send(self.local.handle, destination, self.local.payload, 32, None,
                              reply, len(reply), timeout_ms)
            if count:
                address, status, rtt = struct.unpack_from("<III", reply)
                if status == 0 and address != destination:
                    return Probe(ip, False, None, wall_now(), time.monotonic(),
                                 "Resposta ICMP de endereço diferente do destino")
                return native_result(ip, status, rtt)
            err = ctypes.get_last_error()
            return native_result(ip, err if err else -1)
        except (OSError, ValueError) as exc:
            return Probe(ip, False, None, wall_now(), time.monotonic(), str(exc))

    def close(self):
        # Chamado somente depois que todas as threads terminam.
        with self.lock:
            for handle in self.handles:
                self.close_handle(handle)
            self.handles.clear()


class CommandICMP:
    name = "Ping do sistema • compatibilidade"
    max_workers = 64

    def probe(self, ip, timeout_ms):
        return probe(ip, timeout_ms)

    def close(self):
        pass


def choose_engine():
    if SYSTEM == "Windows":
        try:
            return NativeICMP()
        except (OSError, AttributeError):
            pass
    if PING_CMD:
        return CommandICMP()
    raise RuntimeError("Nenhum motor ICMP disponível. Verifique o comando ping do sistema.")


@dataclass
class TargetProbeState:
    busy: str = ""
    tracing: bool = False
    trace_waiting: bool = False
    ping_waiting: bool = False
    confirming: bool = False
    last_kind: str = ""
    last_end: float = -math.inf
    guard_until: float = 0.0
    last_destination_end: float = -math.inf
    conservative: bool = False


class ProbeCoordinator:
    """Arbitra ping e traceroute para cada IP, sem bloquear o pool de ping.

    Uma espera por disponibilidade não é uma tentativa ICMP. O estado é
    compartilhado entre sessões e continua válido até o fim de sondas antigas.
    """
    def __init__(self, gap=TRACE_TARGET_GAP, transit_gap=TRACE_TRANSIT_GAP):
        self.gap = gap
        self.transit_gap = min(gap, transit_gap)
        self.cv = threading.Condition()
        self.states = {}
        self.active_traces = set()

    def _state(self, ip):
        st = self.states.get(ip)
        if st is None:
            st = self.states[ip] = TargetProbeState()
        return st

    def _prune(self):
        now = time.monotonic()
        for ip, st in list(self.states.items()):
            if (not st.busy and not st.tracing and not st.ping_waiting
                    and not st.confirming and now >= max(st.guard_until, st.last_end+self.gap)):
                del self.states[ip]

    def begin_trace(self, ip, conservative=False):
        with self.cv:
            self._prune()
            st = self._state(ip)
            if st.tracing:
                return False
            st.tracing = True
            st.conservative = conservative or st.confirming
            self.active_traces.add(ip)
            st.trace_waiting = False
            self.cv.notify_all()
            return True

    def end_trace(self, ip):
        with self.cv:
            st = self._state(ip)
            st.tracing = st.trace_waiting = False
            self.active_traces.discard(ip)
            # guard_until já foi registrado na conclusão de cada sonda
            # potencialmente entregue, inclusive TIMEOUT.
            self.cv.notify_all()

    def try_ping(self, ip):
        """Reserva antes de submeter ao executor. False = reagendar, sem perda."""
        with self.cv:
            st = self._state(ip)
            now = time.monotonic()
            ready = max(st.guard_until, st.last_end+self.transit_gap if st.tracing else 0.0)
            # Se ambos estiverem aguardando, alterna; confirmação de falhas
            # tem prioridade absoluta. Evita starvation com intervalos curtos.
            trace_turn = (st.tracing and st.trace_waiting and st.last_kind == "ping"
                          and not st.confirming)
            if st.busy or now < ready or trace_turn:
                st.ping_waiting = True
                self.cv.notify_all()
                return False
            st.ping_waiting = False
            st.busy = "ping"
            return True

    def confirming(self, ip, enabled):
        with self.cv:
            st = self._state(ip)
            st.confirming = enabled
            if enabled and st.tracing:
                # Se o monitor entrar em validação, mantém a proteção máxima
                # pelo restante da sessão. Não descarta nenhuma perda medida.
                st.conservative = True
            self.cv.notify_all()

    def acquire_trace(self, ip, stop):
        with self.cv:
            st = self._state(ip)
            st.trace_waiting = True
            try:
                while not stop.is_set():
                    now = time.monotonic()
                    ping_turn = st.ping_waiting and st.last_kind != "ping"
                    # Antes de qualquer TTL, preserve a separação de pacotes
                    # possivelmente entregues ao destino (inclusive o ping).
                    # TTL expirado em outro roteador não renova essa janela.
                    ready = max(st.guard_until, st.last_destination_end+self.gap,
                                st.last_end+self.transit_gap)
                    if (not st.busy and not st.confirming and not ping_turn
                            and now >= ready):
                        st.busy = "trace"
                        return True
                    self.cv.wait(min(0.05, max(0.001, ready-now)) if now < ready else 0.05)
                return False
            finally:
                st.trace_waiting = False
                self.cv.notify_all()

    def release(self, ip, kind, proven_transit=False, sent=True):
        with self.cv:
            st = self._state(ip)
            if st.busy != kind:
                raise RuntimeError("Reserva ICMP incompatível")
            now = time.monotonic()
            st.busy = ""
            if sent:
                proven_transit = proven_transit and not st.conservative
                st.last_kind = kind
                st.last_end = now
                if kind == "ping" or not proven_transit:
                    st.last_destination_end = now
                if kind == "trace" and not proven_transit:
                    st.guard_until = now+self.gap
            self.cv.notify_all()

    def clear_monitor(self, ips):
        with self.cv:
            for ip in ips:
                st = self.states.get(ip)
                if st is not None:
                    st.ping_waiting = st.confirming = False
            self._prune()
            self.cv.notify_all()

    def is_tracing(self, ip):
        with self.cv:
            st = self.states.get(ip)
            return bool(st and st.tracing)

    def is_conservative(self, ip):
        with self.cv:
            st = self.states.get(ip)
            return bool(st and st.conservative)

    def tracing_count(self):
        with self.cv:
            return len(self.active_traces)


class AdaptiveLimits:
    """Controle AIMD dentro dos tetos explícitos do operador.

    Timeout de rede não é erro local. A ocupação do pool e erros de execução
    regulam a velocidade; os resultados ICMP nunca são descartados.
    """
    def __init__(self, rate, workers, adaptive=True):
        self.max_rate = max(1, int(rate))
        self.max_workers = max(1, int(workers))
        self.adaptive = adaptive
        self.rate = min(self.max_rate, 150) if adaptive else self.max_rate
        self.parallel = min(self.max_workers, 32) if adaptive else self.max_workers
        self.cooldown = 0
        self.reason = "rampa" if adaptive else "fixo"

    def update(self, elapsed, sent, completed, errors, peak, blocked, demand):
        if not self.adaptive:
            return
        significant_errors = errors >= 2 and errors / max(1, completed) >= .05
        if significant_errors:
            self.rate = max(1, int(self.rate*.7))
            self.parallel = max(1, int(self.parallel*.75))
            self.cooldown = 3
            self.reason = "erros locais"
            return
        if self.cooldown:
            self.cooldown -= 1
            self.reason = "estabilizando"
            return
        if demand:
            if blocked and self.parallel < self.max_workers:
                self.parallel = min(self.max_workers, self.parallel + max(4, math.ceil(self.parallel*.35)))
                self.reason = "aumentando concorrência"
            elif blocked and self.parallel == self.max_workers:
                # Pool saturado: aproxima teto efetivo da vazão realmente
                # concluída, sem chamar timeouts de falhas locais.
                if completed > 0:
                    sustainable = max(1, math.ceil(completed/max(.001, elapsed)*1.15+3))
                    if sustainable < self.rate:
                        self.rate = max(1, max(sustainable, int(self.rate*.8)))
                self.reason = "capacidade do pool"
            else:
                self.rate = min(self.max_rate, self.rate + max(5, math.ceil(self.rate*.25)))
                self.reason = "adaptativo"
        else:
            if self.parallel > 4 and peak < self.parallel*.45:
                self.parallel = min(self.max_workers, max(4, math.ceil(peak*1.5), int(self.parallel*.8)))
            self.reason = "ocioso"


class PingSchedule:
    """Quatro filas com entradas versionadas; uma reserva por IP.

    Descoberta recebe ~80% da capacidade quando não há críticos pendentes.
    IPs silenciosos comuns são redescobertos após a primeira passagem.
    Após a primeira passagem, confirmação e críticos têm peso superior, sem
    impedir que IPs normais ou silenciosos avancem.
    """
    DISCOVERY_PLAN = ("urgent","new","new","new","new","normal","new","new",
                      "urgent","new","new","new","normal")
    STEADY_PLAN = ("urgent","normal","urgent","normal","urgent","silent",
                   "urgent","normal","urgent")

    def __init__(self, ips, priorities, start):
        self.ips = set(ips)
        self.priorities = set(priorities) & self.ips
        self.heaps = {k: [] for k in ("urgent","new","normal","silent")}
        self.pending = {}
        self.sequence = count()
        self.seen = set()
        self.known = set()
        self.suspects = {}
        self.confirmed = set()
        self.last_started = {}
        self.inflight = set()
        self.cursor = 0
        self.last_phase = True
        for ip in ips:
            self.put(ip, start)

    def lane(self, ip):
        if ip in self.priorities or ip in self.suspects:
            return "urgent"
        if ip not in self.seen:
            return "new"
        return "normal" if ip in self.known else "silent"

    def put(self, ip, due):
        lane = self.lane(ip)
        item = (due, next(self.sequence), ip)
        self.pending[ip] = (lane, item)
        heapq.heappush(self.heaps[lane], item)

    def head(self, lane):
        heap = self.heaps[lane]
        while heap and self.pending.get(heap[0][2]) != (lane, heap[0]):
            heapq.heappop(heap)
        return heap[0] if heap else None

    def take(self, lane):
        item = heapq.heappop(self.heaps[lane])
        del self.pending[item[2]]
        return item[2]

    def edit_priority(self, ip, enabled, now, critical_interval, interval, discovery_interval):
        if ip not in self.ips:
            return
        if enabled:
            if ip not in self.priorities and len(self.priorities) >= MAX_PRIORITY_IPS:
                return
            self.priorities.add(ip)
        else:
            self.priorities.discard(ip)
        # A conclusão de uma tentativa em andamento fará o reagendamento.
        pending = self.pending.get(ip)
        if pending is None:
            return
        _, item = pending
        if ip in self.suspects:
            due = item[0]
        elif enabled:
            due = min(item[0], max(now, self.last_started.get(ip, -math.inf)+critical_interval))
        else:
            period = interval if ip in self.known else discovery_interval
            due = max(now, self.last_started.get(ip, -math.inf)+period) if ip in self.seen else now
        self.put(ip, due)

    def choose(self, ready):
        discovery = len(self.seen) < len(self.ips)
        if discovery != self.last_phase:
            self.cursor = 0
            self.last_phase = discovery
        plan = self.DISCOVERY_PLAN if discovery else self.STEADY_PLAN
        for _ in plan:
            lane = plan[self.cursor % len(plan)]
            self.cursor = (self.cursor + 1) % len(plan)
            if lane in ready:
                return lane
        return None


def monitor_worker(ips, workers, interval, timeout_ms, stop, results, engine=None,
                   confirm_failures=DEFAULT_CONFIRM_FAILURES, rate_limit=DEFAULT_RATE,
                   discovery_interval=DEFAULT_DISCOVERY, retry_delay=RETRY_DELAY, coordinator=None,
                   adaptive=True, initial_priorities=(), priority_commands=None,
                   critical_interval=1.0):
    """Agendamento escalável, sem duas sondas simultâneas para o mesmo IP."""
    coordinator = coordinator or ProbeCoordinator()
    priority_commands = priority_commands if priority_commands is not None else queue.Queue()
    try:
        engine = engine or choose_engine()
        workers = max(1, min(workers, engine.max_workers, len(ips)))
        limits = AdaptiveLimits(rate_limit, workers, adaptive)
        results.put(("engine", (engine.name, workers, rate_limit)))
        finished = queue.Queue()
        start = time.monotonic()
        sched = PingSchedule(ips, initial_priorities, start)
        flying = {k: 0 for k in sched.heaps}
        in_flight = 0
        next_send = start
        batch = []
        last_flush = start
        last_control = start
        issued = completed = local_errors = peak = 0
        blocked = demand = False

        def publish():
            results.put(("scheduler", {"rate": limits.rate, "parallel": limits.parallel,
                                       "in_flight": in_flight, "priority": len(sched.priorities),
                                       "adaptive": adaptive, "reason": limits.reason}))

        def perform(ip, dispatched, lane):
            try:
                item = engine.probe(ip, timeout_ms)
            except Exception as exc:
                item = Probe(ip, False, None, wall_now(), time.monotonic(), str(exc))
            finally:
                coordinator.release(ip, "ping")
            finished.put((ip, dispatched, lane, item))

        def process(item):
            nonlocal in_flight, completed, local_errors
            ip, dispatched, lane, result = item
            in_flight -= 1
            flying[lane] -= 1
            sched.inflight.discard(ip)
            completed += 1
            local_errors += bool(result.error)
            batch.append(result)
            sched.seen.add(ip)
            now = time.monotonic()
            if stop.is_set():
                return
            critical = ip in sched.priorities
            active_period = critical_interval if critical else interval
            slow_period = critical_interval if critical else discovery_interval
            if result.error:
                sched.suspects.pop(ip, None)
                due = now + max(1.0, active_period if ip in sched.known else slow_period)
            elif result.ok:
                sched.known.add(ip)
                sched.confirmed.discard(ip)
                sched.suspects.pop(ip, None)
                due = max(now+.05, dispatched+active_period)
            elif ip in sched.known:
                if ip in sched.confirmed:
                    due = max(now+.05, dispatched+active_period)
                else:
                    misses = sched.suspects.get(ip, 0)+1
                    if misses >= confirm_failures:
                        sched.confirmed.add(ip)
                        sched.suspects.pop(ip, None)
                        due = max(now+.05, dispatched+active_period)
                    else:
                        sched.suspects[ip] = misses
                        due = now+retry_delay
            else:
                due = max(now+.05, dispatched+slow_period)
            coordinator.confirming(ip, ip in sched.suspects)
            sched.put(ip, due)

        publish()
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="NetWatch") as pool:
            while not stop.is_set() or in_flight:
                while True:
                    try:
                        process(finished.get_nowait())
                    except queue.Empty:
                        break
                now = time.monotonic()
                if batch and (len(batch)>=32 or now-last_flush>=.08 or stop.is_set()):
                    results.put(("batch", batch[:]))
                    batch.clear()
                    last_flush = now
                if stop.is_set():
                    if not in_flight:
                        break
                    try:
                        process(finished.get(timeout=.05))
                    except queue.Empty:
                        pass
                    continue

                # Alterações de prioridade entram em vigor durante a sessão.
                while True:
                    try:
                        ip, enabled = priority_commands.get_nowait()
                    except queue.Empty:
                        break
                    sched.edit_priority(ip, enabled, now, critical_interval, interval, discovery_interval)

                if now-last_control >= 1:
                    limits.update(now-last_control, issued, completed, local_errors,
                                  peak, blocked, demand)
                    issued = completed = local_errors = 0
                    peak = in_flight
                    blocked = demand = False
                    last_control = now
                    publish()

                heads = {lane: sched.head(lane) for lane in sched.heaps}
                due = {lane for lane, item in heads.items() if item is not None and item[0]<=now}
                # Não repete IPs silenciosos durante a primeira passagem;
                # críticos continuam na fila urgente independentemente disso.
                if len(sched.seen) < len(sched.ips):
                    due.discard("silent")
                demand |= bool(due)
                cap = limits.parallel
                blocked |= bool(due and in_flight>=cap)
                ready = set(due)
                # Isola as operações lentas e dá espaço a outras classes, mas
                # aproveita toda a capacidade se nenhuma outra classe aguarda.
                reserve = min(8, cap//4) if cap>1 else 0
                if reserve and (heads["urgent"] or heads["normal"]):
                    if flying["new"]+flying["silent"] >= max(1,cap-reserve):
                        ready.difference_update(("new","silent"))
                if reserve and (heads["new"] or heads["normal"] or heads["silent"]):
                    if flying["urgent"] >= max(1,cap-reserve):
                        ready.discard("urgent")
                # O motor pode estar saturado na cota de uma classe mesmo
                # sem ocupar o pool inteiro: isso também pede mais concorrência.
                blocked |= bool(due-ready)
                if not ready and in_flight==0:
                    ready = due
                lane = sched.choose(ready) if in_flight<cap and now>=next_send and ready else None
                if lane is not None:
                    ip = sched.take(lane)
                    if not coordinator.try_ping(ip):
                        sched.put(ip, now+.05)
                        continue
                    in_flight += 1
                    flying[lane] += 1
                    sched.inflight.add(ip)
                    sched.last_started[ip] = now
                    peak = max(peak, in_flight)
                    issued += 1
                    try:
                        pool.submit(perform, ip, now, lane)
                    except Exception:
                        coordinator.release(ip,"ping",sent=False)
                        raise
                    next_send = now+1.0/limits.rate
                    continue

                timeout = .05
                if in_flight<cap:
                    # Se só filas bloqueadas por concorrência estiverem prontas,
                    # aguarda conclusão em vez de entrar em loop de CPU.
                    allowed = [item[0] for lane_, item in heads.items() if item and
                               (lane_ in ready or item[0]>now)]
                    if allowed:
                        timeout = min(timeout,max(.0002,max(next_send,min(allowed))-now))
                if batch:
                    timeout = min(timeout,max(.0002,.08-(now-last_flush)))
                if in_flight:
                    try:
                        process(finished.get(timeout=timeout))
                    except queue.Empty:
                        pass
                else:
                    stop.wait(timeout)
            if batch:
                results.put(("batch", batch[:]))
    except Exception as exc:
        results.put(("error",str(exc)))
    finally:
        coordinator.clear_monitor(ips)
        try:
            if engine is not None:
                engine.close()
        finally:
            results.put(("finished",time.monotonic()))


# Traceroute ICMP: cada tentativa usa TTL variável e mede a resposta do salto.
# A API documenta IP_OPTION_INFORMATION32 para o parâmetro RequestOptions em x64.
# https://learn.microsoft.com/windows/win32/api/icmpapi/nf-icmpapi-icmpsendecho
# https://learn.microsoft.com/windows/win32/api/ipexport/ns-ipexport-ip_option_information32
TRACE_RATE = 20
TRACE_MAX_WINDOWS = 3


@dataclass
class TraceReply:
    ttl: int
    address: str | None
    rtt: float | None
    kind: str
    detail: str = ""
    wall: datetime = field(default_factory=wall_now)

    @property
    def response(self):
        return self.kind in ("SALTO", "DESTINO", "INACESSÍVEL", "SEM IP")


class IPOptions32(ctypes.Structure):
    _fields_ = [("ttl", ctypes.c_uint8), ("tos", ctypes.c_uint8),
                ("flags", ctypes.c_uint8), ("size", ctypes.c_uint8),
                ("data", ctypes.c_uint32)]


def trace_native_reply(target, ttl, address, status, rtt=None, has_reply=True):
    """Normaliza códigos de retorno sem confundir erro local com perda ICMP."""
    responder = None
    if has_reply and address:
        responder = str(ipaddress.IPv4Address(address.to_bytes(4, "little")))
    if status == 0:
        if responder == target:
            return TraceReply(ttl, responder, float(rtt) if rtt is not None else None, "DESTINO")
        return TraceReply(ttl, responder, None, "ERRO", "Resposta de eco fora do destino")
    if status in (11013, 11014):
        if responder:
            return TraceReply(ttl, responder, float(rtt) if rtt is not None else None,
                              "SALTO", "TTL expirado")
        return TraceReply(ttl, None, None, "SEM IP", "TTL expirado; a API não retornou o IP")
    if status in (11002, 11003, 11004, 11005, 11009, 11015, 11016):
        if responder:
            return TraceReply(ttl, responder, float(rtt) if rtt is not None else None,
                              "INACESSÍVEL", f"ICMP código {status}")
        # Sem endereço da resposta, não inventamos um salto.
        return TraceReply(ttl, None, None, "SEM IP", f"ICMP código {status} sem endereço")
    if status == 11010:
        return TraceReply(ttl, None, None, "TIMEOUT", "Sem resposta no tempo limite")
    return TraceReply(ttl, None, None, "ERRO", f"Windows ICMP: código {status or -1}")


class NativeTraceICMP(NativeICMP):
    """Handles e buffers exclusivos do traceroute, independentes do PingMonitor."""
    name = "ICMP nativo • Windows"

    def trace_probe(self, ip, ttl, timeout_ms):
        try:
            if not hasattr(self.local, "handle"):
                handle = self.open()
                with self.lock:
                    self.handles.append(handle)
                self.local.handle = handle
                self.local.payload = ctypes.create_string_buffer(b"NetWatch ICMP traceroute 012345", 32)
                self.local.reply = ctypes.create_string_buffer(128)
                self.local.opts = IPOptions32()
            options = self.local.opts
            options.ttl = ttl
            reply = self.local.reply
            ctypes.memset(reply, 0, len(reply))
            destination = int.from_bytes(ipaddress.IPv4Address(ip).packed, "little")
            ctypes.set_last_error(0)
            count = self.send(self.local.handle, destination, self.local.payload, 32,
                              ctypes.byref(options), reply, len(reply), timeout_ms)
            if count:
                address, status, rtt = struct.unpack_from("<III", reply)
                return trace_native_reply(ip, ttl, address, status, rtt)
            return trace_native_reply(ip, ttl, 0, ctypes.get_last_error(), has_reply=False)
        except (OSError, ValueError) as exc:
            return TraceReply(ttl, None, None, "ERRO", str(exc))


TRACE_SOURCE_RE = re.compile(r"(?:reply\s+from|resposta\s+de|from|de|desde|respuesta\s+de)\s+(\d{1,3}(?:\.\d{1,3}){3})\b", re.I)


def parse_trace_ping(target, ttl, output, returncode, stderr=""):
    """Extrai apenas endereços de linhas de resposta; nunca do cabeçalho Pinging."""
    lower = (output + "\n" + stderr).casefold()
    local_errors = ("general failure", "falha geral", "transmit failed",
                    "falha na transmissão", "falha ao transmitir", "access is denied",
                    "acesso negado", "operation not permitted", "permission denied",
                    "invalid option", "opção inválida", "invalid argument")
    if any(term in lower for term in local_errors):
        return TraceReply(ttl, None, None, "ERRO", (stderr or output).strip()[:150])
    for line in output.splitlines():
        source = TRACE_SOURCE_RE.search(line)
        if not source:
            continue
        try:
            address = str(ipaddress.IPv4Address(source.group(1)))
        except ValueError:
            continue
        text = line.casefold()
        rtt = RTT_RE.search(line)
        value = None
        if rtt:
            value = float(rtt.group(2).replace(",", "."))
            if rtt.group(1) == "<":
                value /= 2  # <1 ms: estimativa, não tempo de execução do subprocesso.
        if TTL_RE.search(line):
            if address == target:
                return TraceReply(ttl, address, value, "DESTINO")
            return TraceReply(ttl, address, None, "ERRO", "Resposta de eco fora do destino")
        if (("ttl" in text and any(w in text for w in ("expir", "exceed", "exced", "transit", "agot")))
                or "time to live exceeded" in text or "time exceeded" in text
                or "tempo de vida excedido" in text):
            return TraceReply(ttl, address, value, "SALTO", "TTL expirado")
        if any(w in text for w in ("unreachable", "inacess", "inalcanç", "inacces", "unreach")):
            return TraceReply(ttl, address, value, "INACESSÍVEL", line.strip()[:150])
    if returncode >= 2 and SYSTEM != "Windows":
        return TraceReply(ttl, None, None, "ERRO", (stderr or output).strip()[:150])
    return TraceReply(ttl, None, None, "TIMEOUT", "Sem resposta identificável")


class CommandTraceICMP:
    name = "Ping TTL • compatibilidade"

    def trace_probe(self, ip, ttl, timeout_ms):
        if SYSTEM == "Windows":
            args = [PING_CMD or "ping", "-4", "-n", "1", "-w", str(timeout_ms), "-i", str(ttl), ip]
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        elif SYSTEM == "Darwin":
            args = [PING_CMD or "ping", "-n", "-c", "1", "-W", str(timeout_ms), "-m", str(ttl), ip]
            flags = 0
        else:
            args = [PING_CMD or "ping", "-n", "-c", "1", "-W", f"{timeout_ms/1000:.3f}", "-t", str(ttl), ip]
            flags = 0
        try:
            result = subprocess.run(args, capture_output=True,
                                    timeout=timeout_ms/1000+2, creationflags=flags)
            encoding = locale.getpreferredencoding(False)
            return parse_trace_ping(ip, ttl, result.stdout.decode(encoding, errors="replace"),
                                    result.returncode, result.stderr.decode(encoding, errors="replace"))
        except subprocess.TimeoutExpired:
            return TraceReply(ttl, None, None, "ERRO", "Processo ping excedeu o limite")
        except OSError as exc:
            return TraceReply(ttl, None, None, "ERRO", str(exc))

    def close(self):
        pass


def choose_trace_engine(mode="Automático"):
    if mode != "Ping TTL" and SYSTEM == "Windows":
        try:
            return NativeTraceICMP()
        except (OSError, AttributeError):
            pass
    if PING_CMD:
        return CommandTraceICMP()
    raise RuntimeError("Nenhum motor de traceroute disponível. Verifique o comando ping.")


@dataclass
class HopStats:
    ttl: int
    sent: int = 0
    received: int = 0
    errors: int = 0
    last: float | None = None
    minimum: float | None = None
    maximum: float | None = None
    sum_rtt: float = 0.0
    rtt_count: int = 0
    delta_sum: float = 0.0
    delta_count: int = 0
    previous_rtt: float | None = None
    previous_address: str | None = None
    current_addresses: tuple = ()
    previous_addresses: tuple = ()
    all_addresses: set = field(default_factory=set)
    changes: int = 0
    current_kind: str = "AGUARDANDO"
    last_cycle: int = 0
    current_sent: int = 0
    current_received: int = 0
    last_detail: str = ""
    history: deque = field(default_factory=lambda: deque(maxlen=100))

    @property
    def loss(self):
        return 100*(self.sent-self.received)/self.sent if self.sent else None

    @property
    def average(self):
        return self.sum_rtt/self.rtt_count if self.rtt_count else None

    @property
    def variation(self):
        return self.delta_sum/self.delta_count if self.delta_count else None

    def apply(self, cycle, replies, expected):
        self.last_cycle = cycle
        self.current_sent = self.current_received = 0
        self.last_detail = ""
        self.last = None
        addresses = set()
        kinds = set()
        for reply in replies:
            self.history.append((cycle, reply))
            kinds.add(reply.kind)
            if reply.detail:
                self.last_detail = reply.detail
            if reply.kind == "ERRO":
                self.errors += 1
                self.previous_rtt = self.previous_address = None
                continue
            self.sent += 1
            self.current_sent += 1
            if not reply.response:
                self.previous_rtt = self.previous_address = None
                continue
            self.received += 1
            self.current_received += 1
            if reply.address:
                addresses.add(reply.address)
                self.all_addresses.add(reply.address)
            if reply.rtt is not None:
                self.last = reply.rtt
                self.sum_rtt += reply.rtt
                self.rtt_count += 1
                self.minimum = reply.rtt if self.minimum is None else min(self.minimum, reply.rtt)
                self.maximum = reply.rtt if self.maximum is None else max(self.maximum, reply.rtt)
                # Comparar RTTs consecutivos do mesmo respondente; não misturar ECMP.
                if self.previous_rtt is not None and reply.address and self.previous_address == reply.address:
                    self.delta_sum += abs(reply.rtt-self.previous_rtt)
                    self.delta_count += 1
                self.previous_rtt, self.previous_address = reply.rtt, reply.address
            else:
                self.previous_rtt = self.previous_address = None
        self.current_addresses = tuple(sorted(addresses, key=ipaddress.IPv4Address))
        if "DESTINO" in kinds:
            self.current_kind = "DESTINO"
        elif "SALTO" in kinds:
            self.current_kind = "RESPONDEU" if self.current_received == self.current_sent else "PARCIAL"
        elif "INACESSÍVEL" in kinds:
            self.current_kind = "INACESSÍVEL"
        elif "SEM IP" in kinds:
            self.current_kind = "SEM IP"
        elif self.current_sent:
            self.current_kind = "SEM RESPOSTA"
        else:
            self.current_kind = "ERRO LOCAL"
        changed = None
        # Ausência de resposta não significa mudança de roteador.
        # A comparação só usa ciclos completos sem erro local.
        if self.current_addresses and len(replies) == expected and "ERRO" not in kinds:
            if self.previous_addresses and self.previous_addresses != self.current_addresses:
                self.changes += 1
                changed = (self.previous_addresses, self.current_addresses)
            self.previous_addresses = self.current_addresses
        return changed


class TracePacer:
    """Limite de disparo separado do monitor principal, sem rajadas acumuladas."""
    def __init__(self, rate):
        self.spacing = 1.0/rate
        self.next_send = 0.0
        self.lock = threading.Lock()

    def acquire(self, stop):
        while not stop.is_set():
            with self.lock:
                now = time.monotonic()
                delay = self.next_send-now
                if delay <= 0:
                    self.next_send = now+self.spacing
                    return True
            if stop.wait(delay):
                return False
        return False


TRACE_SHARED_PACER = TracePacer(TRACE_RATE)


def trace_worker(target, max_hops, attempts, timeout_ms, interval, continuous,
                 stop, results, mode="Automático", engine=None, rate=TRACE_RATE,
                 coordinator=None, conservative=False):
    """MTR adaptativo: uma amostra por TTL por padrão, ciclos incrementais.

    O ping e o traceroute nunca têm sondas simultâneas para o mesmo IP.
    Só respostas TTL expirado de outro IP autorizam aceleração de trânsito.
    """
    coordinator = coordinator or ProbeCoordinator()
    registered = False
    try:
        registered = coordinator.begin_trace(target, conservative)
        if not registered:
            raise RuntimeError("Já existe um traceroute em execução para esse IP. Aguarde sua conclusão.")
        engine = engine or choose_trace_engine(mode)
        results.put(("engine", engine.name))
        pacer = TRACE_SHARED_PACER if rate == TRACE_RATE else TracePacer(rate)
        cycle = 0
        # Após descobrir o destino, procura ao redor do último TTL conhecido.
        # Se a rota alongar ou o destino silenciar, expande em ciclos sucessivos.
        scan_limit = max_hops
        while not stop.is_set():
            cycle += 1
            results.put(("begin", cycle))
            reached = None
            final_ttl = 0
            for ttl in range(1, scan_limit+1):
                if stop.is_set():
                    break
                replies = []
                for _ in range(attempts):
                    if not coordinator.acquire_trace(target, stop):
                        break
                    sent = False
                    proven_transit = False
                    try:
                        if not pacer.acquire(stop) or stop.is_set():
                            break
                        sent = True
                        try:
                            reply = engine.trace_probe(target, ttl, timeout_ms)
                        except Exception as exc:
                            reply = TraceReply(ttl, None, None, "ERRO", str(exc))
                        replies.append(reply)
                        # Só relaxa o intervalo se houver prova de TTL expirado
                        # em outro IP. Timeout e erro são conservadores.
                        proven_transit = (reply.kind == "SALTO" and
                                          bool(reply.address) and reply.address != target)
                    finally:
                        coordinator.release(target, "trace", proven_transit, sent)
                if replies:
                    final_ttl = ttl
                    results.put(("hops", (cycle, [(ttl, replies)])))
                    if any(r.kind == "DESTINO" for r in replies):
                        reached = ttl
                        break
                if stop.is_set():
                    break
            if stop.is_set():
                break
            results.put(("cycle_done", (cycle, final_ttl, reached)))
            if reached is not None:
                scan_limit = min(max_hops, reached+2)
            else:
                scan_limit = min(max_hops, scan_limit+4)
            if not continuous:
                break
            stop.wait(interval)
    except Exception as exc:
        results.put(("error", str(exc)))
    finally:
        try:
            if engine is not None:
                engine.close()
        finally:
            if registered:
                coordinator.end_trace(target)
            results.put(("finished", stop.is_set()))


# Paleta escura, contrastes de leitura e estados consistentes em toda a tela.
BG = "#0b1220"
PANEL = "#111d2e"
FIELD = "#19283c"
LINE = "#293a50"
INK = "#edf5ff"
MUTED = "#9aabc1"
BLUE = "#3d85f6"
GREEN = "#40ce98"
RED = "#ff6b79"
AMBER = "#e9bd6b"
GREY = "#51647e"
STATE_COLOR = {"ONLINE": GREEN, "CAIU": RED, "VALIDANDO": AMBER, "SEM RESPOSTA": GREY,
               "AGUARDANDO": "#34475f", "ERRO": BLUE}
STATE_FILL = {"ONLINE": "#17533f", "CAIU": "#7d2938", "VALIDANDO": "#755325", "SEM RESPOSTA": "#28384d",
              "AGUARDANDO": "#18263a", "ERRO": "#224a78"}
PAGE_SIZE = 256


# Ícone NetWatch original, embutido para não depender de arquivos externos.
APP_ICON_PNG = {
    128: (
        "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"
        "hLkcNSvvoPbytxHm+hDSmZQHMwP+2YGv/TSJS1Yy+8bfxYYBWIPyXHt886Mi076rz0vN/TzYEdpfWgDAsg72PP6JfDQ164O9LS/r"
        "oy9vQEWjFmPQvs/cmz9Ics4VhLluhHJmwH8dwTdBDieSYt7aB1BuFB36qGic3pbNumPLo8qJJv/00K+/vIemd4/QfoDSW15t3Ghp"
        "alJ9P//2kbJLrupNtzW/KV67LIzVzVU6n0Mqh/IF15Nu20muqwXlxUfdbGEG/HOr+U4kyaX3foZY9Xx0PosTiRNmesLWn3/JCbM9"
        "P2jb/J1P07jO4bGHSs7nHX3Ps+ZmS2Ojk970s+diNcsv7z+y+bJE/aogUl6vtJ9FeXEql9yMzvXRd2Qr0vGKOQI7A/459vYHOD8x"
        "a3kR/AZ0LoN0XHSQ1S3/8SUn09GyP1q54C09rb/K03LbqNH76Te9a2mxgKxZdt+Tue4Da9NtO+ZVLbk1dKMJqf0sUkWoWHQjTjRJ"
        "38HfYLSPdKIz4J+jJI+QCqsDtJ+metXdzFv7h7jxSnQ+i3Q8pOeaQ0//o+o9sKkrUlH/toPPfnkf65Bs3DhBAQBgnehp/UK2Zvnb"
        "H8l27l3bd2TrvHjd0iBSXqu0n8MaQ2ruKpJzriLX2Uqu6yACUbAIJTYwnQF/vB+TReBDdL4ft6yGubd+hPrVbwcLOsjhROLoIKMP"
        "Pf1Pqnvfc11erPbuQy889BJNTYqHHjJnfzfr1knWrzfzb/5MZaZj2xNusu7aBXd+Oii7ZJkb5nKFyZrROCb06dr9S9q3Pkrm+B6E"
        "VEg3OiR9THGoop0Bf7T3CYqKUyjp2jA/mN6tWnE7VSvuxCurIMzlAIMTjROku8KWnz/o9B/e0uUl6u8+9NI/vEhjo8PGjeHk3dFQ"
        "Ieje83+V4949a/V7Td1Vb8NqK42fQSgHFYmg8zm69z1P1+5f0t/WjPazhcWK0im+JAg1wYdqGd6kOlZ/Y8jnhJ2QCR73PnADppsx"
        "TBG3ptC5YzRGB2BBOh7R6kupWHQjFYtvLqR3/RAT5hGOV0jztmzWR5/9Vyff17bbLav67UPPjx38CTz9dRIKoUTdFe9ep4PcZ6uW"
        "NDLr2veGsapLlMmHQod5pHJRXmFP3lxnC5mOPaTbdpDvPIif7kD7WYyfKbQcnTfNP6lhU07zrUU6HspLoGLlRCsuIV6/lFjtYmI1"
        "C1AR7yTwBSWzYTaj2zf/P+fE1p9hQv/7sq7qY0d+8dUTNDWpQl3n3N2ZgHUC1pvZ17z/7ny64yuRVP3SmhV3UbPyrtAtq1Am0MIE"
        "ORAS6UaRqnAaHYQYv58g002Q7kTIydl4+dweE9H8cT5aa5BeHC9Zh3KjqEi02MMHJsgXSrqqoPGhnzc9e59TJ7Y9Seb4rh4Vrfjz"
        "o6/+6/8CGC/4ZyPaDJiZhXf8VXnfsVf/WPv9H41VzKuvWn4blUtv05FULVikCQNhdVDgfqkQQiGUU3IA80V9WAqm3xgKrfkCoRyk"
        "41mhMGE2bXv2b3I6m39B+tgOXzrut6PJ+i8eeO7BYn1/vZ2IpJ4dCkMkbsHaP63vPbbrDwjzH/WS9fXlDaspb3gDsdol2k1UWKEQ"
        "Vhcyj1ZrYY0ujGG3M9gPICGVaxEgFAaLDXNZcidanL6Dr9F74EWyna15BN/xUrO/dOj5r2ydqNZPngAMfEdjoxpwOhas/aP6zPG2"
        "e4N8333K8W7zUrNSseoFxGoWEKtqQHoxvGSdkW5syKqjix38Qh+/39MmrfbJdR4qhNQn9pPrPqLDfOYFx438MJKq/WnL8/97x0ng"
        "V9oBn+z1FICT39XUJIdK45zrPjTX7z9xp9H5K6yxV0vHWwW4XryqXDgeZx64M+HWiNdtKsdEkzxg8fs7MtaYvDXBHmvtVulGNstE"
        "5ZNtL36tefBZTRLw50IATrEIa8ypF7nwjj8pzwaBGxw/sNLqwEEIi7WTdg0OEA785IQD/xnnN5zd+SdoASxKCRWv2e0m6vpafvm5"
        "7lOUY9RnOtU9G0Fjo0Njo1NsRJw5xm5N1fl4buK831jBjM0IQ6mjYNon5M1P9Pj/MVbpyRgdWkkAAAAASUVORK5CYII="
    ),
    64: (
        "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"
    ),
    48: (
        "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"
    ),
    32: (
        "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"
    ),
    16: (
        "iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAYAAAAf8/9hAAAC7klEQVR42kWTTWhcVRSAv3PvfS8zedPUjKbWxMZaNEiKtsTSIpYW"
        "IiqahfhDVwHRgkihXdqNG1ERxIUWLCIuLG4E3diFBsEftNiatrGppRhrqqQzNTatSZNMMvPe3HtcvJl4VwfuPd+5h/MdQVUQ0QcP"
        "/vCcWBnxaZoAiAYBQ/uIiAJIFK+gMnbmyMOfoioCMHTg6yOr85WDi5UJCIqIAIICgrQJoCAirOvbTqHc/+HE0eGXZcehE8/Wrk19"
        "Xh0/5m2cIBjyfAOaI1qENZhPa9yxc9Qmtw+MOg3Z04vVc8HFCSbqtAIEr/i0SVTs+L9yG2QMGPFLlclQLN/9jPE+K6DBtJ800ybr"
        "ervY8+rjeYIq0uoAyf9jbQQaDD7rMIIoCMZYbOxormbc+8Qgu57fy/q7yvh6EzEGnwVCFkjrGcuLS6gKiKizQAjK8vIiZrlJsr6T"
        "/t1buDw+xT2P3cdP5/8mKkKyoQTOUE66uLOnh18v3SAEcJlXioWYp17czx/VP4kf6qa+0OD00R8ZfmOEk+98T+/OfoZff5LrV+cY"
        "6tzK5sYgb7/1JtcbDVwj9XTfUmLPo/vYEl3kgv7OL++dYu7CLGKF27ZuZHDfdiY/OcPER6cY37SBjeUursym9NxfwJWSmOrUPK+9"
        "8gILNzNWaymFJCY0AzMnLrP78CO4zoiLn01irWVu9l8qf12hu3cgH0oI4Jzj6j83CQjFriISOWzsmB6bYmDvINWfZ1i5VsMVI6LI"
        "kSTJmqEOVFSVQhwhIqgqeHCFiIXpG5w/fpbpsd9wxQhC7lYI2rJCxYmNGkZMUAUxpjV3ASOowjeHv8Q6S1SIWmKalpMmiHGpEWuP"
        "l/q2GZ/WCM2GV58F9anP49Rbpx68980sv2um3teXKPU9YMRFXwggQwe+/aA+P/PSUuUcBG1p13JTaO2DIKqIGEp92+i4ddPHZ9//"
        "br+013nHoZOjIn4kZGmSa8YaKG8XMKI26lhR7Fen3911DFT+AytpRtzlgQNSAAAAAElFTkSuQmCC"
    ),
}


def set_windows_app_identity():
    """Evita agrupar a janela do NetWatch com outros scripts Python no Windows."""
    if SYSTEM == "Windows":
        try:
            setter = ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID
            setter.argtypes = [ctypes.c_wchar_p]
            setter.restype = ctypes.c_long
            setter("NetWatch.MonitorICMP")
        except (AttributeError, OSError):
            pass


TRACE_COLORS = {"DESTINO": GREEN, "RESPONDEU": GREEN, "PARCIAL": AMBER,
                "SEM RESPOSTA": MUTED, "SEM IP": AMBER,
                "INACESSÍVEL": AMBER, "ERRO LOCAL": BLUE, "AGUARDANDO": MUTED}


class TraceWindow(tk.Toplevel):
    """Janela de diagnóstico independente; a thread nunca toca no Tk."""
    def __init__(self, owner, target="", autostart=False):
        super().__init__(owner)
        self.owner = owner
        self.title("NetWatch • Traceroute avançado")
        self.iconphoto(False, *owner.app_icons.values())
        self.configure(bg=BG)
        self.geometry(f"{min(1240, max(1000, self.winfo_screenwidth()-60))}x"
                      f"{min(790, max(660, self.winfo_screenheight()-100))}")
        self.minsize(1000, 660)
        self.target = str(target)
        self.running = False
        self.stopping = False
        self.closed = False
        self.stop_event = threading.Event()
        self.results = queue.Queue()
        self.worker = None
        self.hops = {}
        self.changes = []
        self.cycle = 0
        self.completed_cycles = 0
        self.last_completed_cycle = 0
        self.last_completed_limit = 0
        self.current_limit = 0
        self.last_reached = None
        self.observed_reached = None
        self.last_destination_rtt = None
        self.observed_destination_rtt = None
        self.worker_error = None
        self.engine_name = "Automático"
        self.max_hops = 30
        self.attempts = TRACE_DEFAULT_ATTEMPTS
        self.selected_ttl = None
        self.poll_job = None
        self.start_job = None
        self.start_wall = None
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.build_ui(target)
        self.poll_job = self.after(100, self.poll)
        if autostart and target:
            self.start_job = self.after(120, self.start)

    def label(self, parent, text="", color=INK, size=10, bold=False, bg=PANEL, **kw):
        return self.owner.label(parent, text, color, size, bold, bg, **kw)

    def panel(self, parent, **kw):
        return self.owner.panel(parent, **kw)

    def build_ui(self, target):
        outer = tk.Frame(self, bg=BG, padx=14, pady=10)
        outer.pack(fill="both", expand=True)
        outer.columnconfigure(0, weight=1)
        outer.rowconfigure(3, weight=1)

        header = tk.Frame(outer, bg=BG)
        header.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        tk.Label(header, image=self.owner.app_icons[32], bg=BG, bd=0).pack(side="left", padx=(0, 9))
        self.label(header, "Traceroute / MTR", size=22, bold=True, bg=BG).pack(side="left")
        self.mode_label = self.label(header, "●  PRONTO", color=MUTED, size=10, bold=True, bg=BG)
        self.mode_label.pack(side="left", padx=13)
        self.export_btn = ttk.Button(header, text="Exportar CSV", command=self.export, state="disabled")
        self.export_btn.pack(side="right")
        self.stop_btn = ttk.Button(header, text="■  Parar", style="Stop.TButton", command=self.stop, state="disabled")
        self.stop_btn.pack(side="right", padx=7)
        self.start_btn = tk.Button(header, text="Iniciar", command=self.start, bg="#2366d2", fg=INK,
                                   font=("Segoe UI", 10), relief="flat", bd=0, padx=15, pady=8,
                                   activebackground=BLUE, activeforeground=INK)
        self.start_btn.pack(side="right")

        config = self.panel(outer, padx=10, pady=7)
        config.grid(row=1, column=0, sticky="ew", pady=(0, 8))
        self.target_var = tk.StringVar(value=target)
        self.hops_var = tk.StringVar(value="30")
        self.attempts_var = tk.StringVar(value=str(TRACE_DEFAULT_ATTEMPTS))
        self.timeout_var = tk.StringVar(value="1000")
        self.interval_var = tk.StringVar(value=f"{TRACE_DEFAULT_INTERVAL:g}")
        self.continuous_var = tk.BooleanVar(value=True)
        self.engine_mode_var = tk.StringVar(value="Automático")
        self.pace_mode_var = tk.StringVar(value="Adaptativo")
        self.entries = []
        for i, (name, value, width) in enumerate((
            ("Destino IPv4", self.target_var, 22),
            ("Máx. saltos", self.hops_var, 6),
            ("Sondas / TTL", self.attempts_var, 6),
            ("Timeout (ms)", self.timeout_var, 7),
            ("Pausa (s)", self.interval_var, 6),
        )):
            self.label(config, name, color=MUTED, size=9).grid(row=0, column=i, sticky="w", padx=(0, 9))
            entry = ttk.Entry(config, width=width, textvariable=value)
            entry.grid(row=1, column=i, sticky="ew", padx=(0, 9), pady=(3, 0))
            self.entries.append(entry)
        config.columnconfigure(0, weight=1)
        self.label(config, "Motor ICMP", color=MUTED, size=9).grid(row=0, column=5, sticky="w")
        self.engine_box = ttk.Combobox(config, width=12, state="readonly", textvariable=self.engine_mode_var,
                                       values=("Automático", "Ping TTL"))
        self.engine_box.grid(row=1, column=5, sticky="ew", padx=(0, 8), pady=(3, 0))
        self.label(config, "Ritmo", color=MUTED, size=9).grid(row=0, column=6, sticky="w")
        self.pace_box = ttk.Combobox(config, width=10, state="readonly", textvariable=self.pace_mode_var,
                                     values=("Adaptativo", "Protegido"))
        self.pace_box.grid(row=1, column=6, sticky="ew", padx=(0, 8), pady=(3, 0))
        self.continuous_check = ttk.Checkbutton(config, text="Contínuo (MTR)", variable=self.continuous_var)
        self.continuous_check.grid(row=1, column=7, sticky="w", padx=(3, 0), pady=(3, 0))
        self.entries[0].bind("<Return>", lambda _: self.start())

        cards = tk.Frame(outer, bg=BG)
        cards.grid(row=2, column=0, sticky="ew", pady=(0, 8))
        self.metrics = {}
        self.metric_labels = {}
        for i,(key,title,col) in enumerate((("destination","Destino na última rota",MUTED),
                                             ("hops","Saltos verificados",INK),
                                             ("rtt","RTT do destino",GREEN),
                                             ("cycles","Ciclos completos",INK),
                                             ("changes","Variações de IPs",AMBER))):
            cards.columnconfigure(i, weight=1, uniform="trace_metrics")
            box = self.panel(cards, padx=11, pady=5)
            box.grid(row=0, column=i, sticky="nsew", padx=(0, 7 if i < 4 else 0))
            self.label(box, title, color=MUTED, size=9).pack(anchor="w")
            var = self.metrics[key] = tk.StringVar(value="—" if key in ("rtt","destination") else "0")
            lab = self.label(box, color=col, size=16, bold=True, textvariable=var)
            lab.pack(anchor="w")
            self.metric_labels[key] = lab

        content = tk.Frame(outer, bg=BG)
        content.grid(row=3, column=0, sticky="nsew")
        content.columnconfigure(0, weight=1)
        content.rowconfigure(0, weight=1)
        left = self.panel(content, padx=9, pady=9)
        left.grid(row=0, column=0, sticky="nsew")
        left.rowconfigure(1, weight=1)
        left.columnconfigure(0, weight=1)
        top = tk.Frame(left, bg=PANEL)
        top.grid(row=0, column=0, sticky="ew", pady=(0, 5))
        self.label(top, "Saltos da rota", size=13, bold=True).pack(side="left")
        self.table_status = tk.StringVar(value="Pronto para descobrir")
        self.label(top, color=MUTED, size=9, textvariable=self.table_status).pack(side="right")
        frame = tk.Frame(left, bg=PANEL)
        frame.grid(row=1, column=0, sticky="nsew")
        columns = ("ttl", "responders", "status", "loss", "rx_tx", "last", "avg", "min", "max", "jitter", "changes", "cycle")
        headings = ("TTL","IP(s) respondentes — último ciclo","Status","Perda %","Rx / Tx","Últ. ms","Méd. ms","Mín. ms","Máx. ms","Δ RTT ms","Var.","Ciclo")
        widths = (42,210,110,70,75,66,70,63,63,75,48,48)
        self.tree = ttk.Treeview(frame, columns=columns, show="headings", selectmode="browse", height=6)
        for col, title, width in zip(columns, headings, widths):
            self.tree.heading(col, text=title)
            self.tree.column(col, width=width, minwidth=width if col=="ttl" else 45,
                             anchor="w" if col=="responders" else "center",
                             stretch=col in ("responders","status"))
        vs = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        hs = ttk.Scrollbar(frame, orient="horizontal", command=self.tree.xview)
        vs.pack(side="right", fill="y")
        hs.pack(side="bottom", fill="x")
        self.tree.configure(yscrollcommand=vs.set, xscrollcommand=hs.set)
        self.tree.pack(fill="both", expand=True)
        for kind, color in TRACE_COLORS.items():
            self.tree.tag_configure(kind, foreground=color)
        self.tree.tag_configure("DESTINO", background="#173b36", foreground=GREEN)
        self.tree.bind("<<TreeviewSelect>>", self.on_select)
        self.tree.bind("<Button-3>", self.hop_menu)

        lower = tk.Frame(left, bg=PANEL)
        lower.grid(row=2, column=0, sticky="ew", pady=(8, 0))
        lower.columnconfigure(0, weight=1, uniform="detail")
        lower.columnconfigure(1, weight=1, uniform="detail")
        graphbox = tk.Frame(lower, bg=PANEL)
        graphbox.grid(row=0, column=0, sticky="nsew", padx=(0, 12))
        self.label(graphbox, "RTT médio por TTL", size=11, bold=True).pack(anchor="w")
        self.route_chart = tk.Canvas(graphbox, bg=BG, highlightbackground=LINE, highlightthickness=1, height=106)
        self.route_chart.pack(fill="x", pady=(4, 0))
        self.route_chart.bind("<Configure>", lambda _: self.draw_route_chart())
        self.route_chart.bind("<Button-1>", self.chart_select)
        detailbox = tk.Frame(lower, bg=PANEL)
        detailbox.grid(row=0, column=1, sticky="nsew")
        self.hop_title = tk.StringVar(value="Selecione um salto")
        self.label(detailbox, size=11, bold=True, textvariable=self.hop_title).pack(anchor="w")
        self.hop_detail = tk.StringVar(value="Respostas e variação observada neste TTL.")
        self.label(detailbox, color=MUTED, size=9, textvariable=self.hop_detail,
                   justify="left", anchor="w", wraplength=460).pack(fill="x", pady=(3, 1))
        self.hop_chart = tk.Canvas(detailbox, bg=BG, highlightbackground=LINE, highlightthickness=1, height=48)
        self.hop_chart.pack(fill="x", pady=(3, 0))
        self.hop_chart.bind("<Configure>", lambda _: self.draw_hop_detail())

        # Importante para evitar interpretar rate limiting de ICMP como perda de trânsito.
        self.label(outer, "Perda = falta de resposta ICMP neste TTL; saltos silenciosos não provam perda de tráfego. "
                   "Δ RTT = média de |diferença| entre respostas consecutivas do mesmo IP.",
                   color=MUTED, size=9, bg=BG, justify="left", wraplength=950).grid(row=4,column=0,sticky="w",pady=(5,0))
        footer = tk.Frame(outer,bg=BG)
        footer.grid(row=5,column=0,sticky="ew",pady=(3,0))
        self.status_var = tk.StringVar(value="Pronto • 1 sonda por TTL a cada ciclo")
        self.engine_var = tk.StringVar(value="Ritmo adaptativo • proteção do destino")
        self.label(footer,color=MUTED,bg=BG,size=9,textvariable=self.status_var).pack(side="left")
        self.label(footer,color=MUTED,bg=BG,size=9,textvariable=self.engine_var).pack(side="right")
        self.progress = ttk.Progressbar(outer,mode="determinate")
        self.progress.grid(row=6,column=0,sticky="ew",pady=(3,0))

    def start(self):
        self.start_job = None
        if self.running or self.closed:
            return
        try:
            target = str(ipaddress.IPv4Address(self.target_var.get().strip()))
            max_hops = int(self.hops_var.get())
            attempts = int(self.attempts_var.get())
            timeout = int(self.timeout_var.get())
            interval = float(self.interval_var.get().replace(",", "."))
            if not 1 <= max_hops <= 64:
                raise ValueError("Máximo de saltos: informe de 1 a 64.")
            if not 1 <= attempts <= 5:
                raise ValueError("Sondas por TTL: informe de 1 a 5.")
            if not 100 <= timeout <= 10000:
                raise ValueError("Timeout: informe de 100 a 10000 ms.")
            if not math.isfinite(interval) or not 0.5 <= interval <= 300:
                raise ValueError("Pausa entre ciclos: informe de 0,5 a 300 segundos.")
        except ValueError as exc:
            messagebox.showerror("Configuração inválida", str(exc), parent=self)
            return
        if self.hops and not messagebox.askyesno("Nova sessão", "Iniciar novamente limpa o histórico deste traceroute.", parent=self):
            return
        self.hops.clear()
        self.changes.clear()
        children = self.tree.get_children()
        if children:
            self.tree.delete(*children)
        self.target = target
        self.target_var.set(target)
        self.max_hops, self.attempts = max_hops, attempts
        self.cycle = self.completed_cycles = self.last_completed_cycle = self.last_completed_limit = self.current_limit = 0
        self.last_reached = self.observed_reached = self.last_destination_rtt = None
        self.observed_destination_rtt = None
        self.worker_error = None
        self.selected_ttl = None
        self.start_wall = wall_now()
        self.title(f"NetWatch • Traceroute · {target}")
        self.results = queue.Queue()
        self.stop_event = threading.Event()
        self.running, self.stopping = True, False
        for widget in self.entries:
            widget.configure(state="disabled")
        self.engine_box.configure(state="disabled")
        self.pace_box.configure(state="disabled")
        self.continuous_check.configure(state="disabled")
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.export_btn.configure(state="disabled")
        self.mode_label.configure(text="●  RASTREANDO", fg=GREEN)
        self.progress.configure(maximum=max_hops, value=0)
        self.status_var.set("Iniciando a descoberta da rota…")
        self.refresh_metrics()
        self.draw_route_chart()
        self.draw_hop_detail()
        self.worker = threading.Thread(target=trace_worker, daemon=True, args=(
            target, max_hops, attempts, timeout, interval, self.continuous_var.get(),
            self.stop_event, self.results, self.engine_mode_var.get()
        ), kwargs={"coordinator": self.owner.coordinator,
                   "conservative": self.pace_mode_var.get() == "Protegido"})
        self.worker.start()

    def stop(self):
        if self.running:
            self.stopping = True
            self.stop_event.set()
            self.stop_btn.configure(state="disabled")
            self.mode_label.configure(text="●  PARANDO", fg=AMBER)
            self.status_var.set("Parando… sondas em andamento podem levar até o timeout")

    def finish(self, stopped):
        self.running = self.stopping = False
        for widget in self.entries:
            widget.configure(state="normal")
        self.engine_box.configure(state="readonly")
        self.pace_box.configure(state="readonly")
        self.continuous_check.configure(state="normal")
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        if self.worker_error:
            self.mode_label.configure(text="●  ERRO", fg=AMBER)
            self.status_var.set("Traceroute interrompido por erro • dados disponíveis preservados")
        else:
            self.mode_label.configure(text="●  PARADO" if stopped else "●  CONCLUÍDO", fg=MUTED)
            self.status_var.set("Traceroute parado • dados preservados" if stopped else "Traceroute concluído • dados preservados")

    def update_hop(self, cycle, ttl, replies):
        h = self.hops.setdefault(ttl, HopStats(ttl))
        change = h.apply(cycle, replies, self.attempts)
        if change:
            self.changes.append((wall_now(), cycle, ttl, change[0], change[1]))
        address = " · ".join(h.current_addresses) or ("? (sem IP)" if h.current_kind == "SEM IP" else "*")
        rx_tx = f"{h.received} / {h.sent}"
        values = (ttl, address, h.current_kind, decimal(h.loss) or "—", rx_tx,
                  decimal(h.last) or "—", decimal(h.average) or "—", decimal(h.minimum) or "—",
                  decimal(h.maximum) or "—", decimal(h.variation) or "—", h.changes, cycle)
        iid = str(ttl)
        if self.tree.exists(iid):
            self.tree.item(iid, values=values, tags=(h.current_kind,))
        else:
            self.tree.insert("", "end", iid=iid, values=values, tags=(h.current_kind,))
        current_dest = next((r for r in reversed(replies) if r.kind == "DESTINO"), None)
        if current_dest is not None:
            self.observed_reached = ttl if self.observed_reached is None else min(self.observed_reached, ttl)
            self.observed_destination_rtt = current_dest.rtt

    def poll(self):
        if self.closed:
            return
        dirty = False
        while True:
            try:
                kind, value = self.results.get_nowait()
            except queue.Empty:
                break
            if kind == "engine":
                self.engine_name = value
                self.engine_var.set(f"{value}  |  ritmo por IP")
            elif kind == "begin":
                self.cycle = value
                self.current_limit = 0
                self.observed_reached = None
                self.observed_destination_rtt = None
                # Mantém as últimas amostras visíveis; a coluna Ciclo identifica
                # quando foram coletadas, sem reescrever todas as linhas.
                self.progress.configure(value=0)
                self.table_status.set(f"Ciclo {value} • procurando saltos")
                if not self.stopping:
                    self.status_var.set(f"Ciclo {value} • descoberta em andamento")
                dirty = True
            elif kind == "hops":
                cycle, group = value
                for ttl, replies in group:
                    self.update_hop(cycle, ttl, replies)
                    self.current_limit = max(self.current_limit, ttl)
                # Exibe resultados da rota corrente, sem confundir TTL antigo com o novo ciclo.
                self.progress.configure(value=self.current_limit)
                self.table_status.set(f"Ciclo {cycle} • TTL 1–{self.current_limit}")
                if not self.stopping:
                    self.status_var.set(f"Ciclo {cycle} • verificando até TTL {self.current_limit}/{self.max_hops}")
                self.export_btn.configure(state="normal")
                dirty = True
            elif kind == "cycle_done":
                self.last_completed_cycle, self.last_completed_limit, self.last_reached = value
                self.completed_cycles += 1
                self.last_destination_rtt = self.observed_destination_rtt if self.last_reached else None
                for iid in self.tree.get_children():
                    if int(iid) > self.last_completed_limit:
                        self.tree.delete(iid)
                # O ciclo terminou, inclusive quando o destino não responde.
                self.progress.configure(value=self.max_hops)
                self.table_status.set(f"Ciclo {self.cycle} • rota concluída")
                if not self.stopping:
                    self.status_var.set(f"Ciclo {self.cycle} concluído • " +
                                        (f"destino no TTL {self.last_reached}" if self.last_reached else "destino não respondeu"))
                if self.selected_ttl and self.selected_ttl > self.last_completed_limit:
                    self.selected_ttl = None
                dirty = True
            elif kind == "error":
                self.worker_error = value
                messagebox.showerror("Traceroute", value, parent=self)
            elif kind == "finished":
                self.finish(value)
                dirty = True
        if dirty:
            if self.selected_ttl is None and self.current_limit:
                self.selected_ttl = 1
                if self.tree.exists("1"):
                    self.tree.selection_set("1")
            self.refresh_metrics()
            self.draw_route_chart()
            self.draw_hop_detail()
        if self.running:
            pace = ("protegido" if self.owner.coordinator.is_conservative(self.target)
                    else "adaptativo")
            text = f"{self.engine_name}  |  {pace}"
            if self.engine_var.get() != text:
                self.engine_var.set(text)
        self.poll_job = self.after(100, self.poll)

    def refresh_metrics(self):
        reached = self.last_reached
        if self.last_completed_cycle:
            dest = f"TTL {reached} • OK" if reached else "Não alcançado"
        elif self.observed_reached:
            dest = f"TTL {self.observed_reached} • OK"
        else:
            dest = "Buscando…" if self.running else "—"
        self.metrics["destination"].set(dest)
        self.metric_labels["destination"].configure(fg=GREEN if reached or self.observed_reached else MUTED)
        self.metrics["hops"].set(str(self.current_limit or self.last_completed_limit))
        rtt = self.last_destination_rtt if self.last_completed_cycle else self.observed_destination_rtt
        self.metrics["rtt"].set((decimal(rtt)+" ms") if rtt is not None else "—")
        self.metrics["cycles"].set(str(self.completed_cycles))
        self.metrics["changes"].set(str(len(self.changes)))

    def on_select(self, _=None):
        selected = self.tree.selection()
        if selected:
            self.selected_ttl = int(selected[0])
            self.draw_route_chart()
            self.draw_hop_detail()

    def chart_select(self, event):
        n = self.current_limit or self.last_completed_limit
        width = max(1,self.route_chart.winfo_width()-24)
        if n <= 0:
            return
        ttl = int(max(0,event.x-12)*n/width)+1
        if self.tree.exists(str(ttl)):
            self.tree.selection_set(str(ttl))
            self.tree.see(str(ttl))

    def draw_route_chart(self):
        canvas = self.route_chart
        canvas.delete("all")
        w,h = canvas.winfo_width(),canvas.winfo_height()
        if w < 20 or h < 30:
            return
        n = self.current_limit or self.last_completed_limit
        if not n:
            canvas.create_text(w/2,h/2, text="Aguardando descoberta", fill=MUTED, font=("Segoe UI",9))
            return
        scale = max(1.0,max((self.hops[i].average or 0 for i in range(1,n+1) if i in self.hops),default=0))
        top, bottom = 18,h-19
        canvas.create_text(6,3,text=f"{scale:.1f} ms",fill=MUTED,anchor="nw",font=("Segoe UI",8))
        canvas.create_line(9,bottom,w-9,bottom,fill=LINE)
        step = (w-24)/n
        for ttl in range(1,n+1):
            stat = self.hops.get(ttl)
            avg = stat.average if stat else None
            x = 12+(ttl-.5)*step
            color = GREEN if stat and stat.current_kind=="DESTINO" else BLUE
            if avg is None:
                canvas.create_line(x-2,bottom-8,x+2,bottom-4,fill=AMBER,width=2)
                canvas.create_line(x+2,bottom-8,x-2,bottom-4,fill=AMBER,width=2)
            else:
                height = max(2,avg/scale*max(1,bottom-top))
                canvas.create_rectangle(x-step*.33,bottom-height,x+step*.33,bottom,fill=color,outline="")
            if ttl == self.selected_ttl:
                canvas.create_rectangle(x-step*.46,top,x+step*.46,bottom+1,outline=INK,width=1)
            if n <= 20 or ttl == 1 or ttl == n or ttl % max(2,n//12)==0:
                canvas.create_text(x,h-10,text=str(ttl),fill=MUTED,font=("Segoe UI",8))

    def draw_hop_detail(self):
        canvas = self.hop_chart
        canvas.delete("all")
        stat = self.hops.get(self.selected_ttl)
        if not stat:
            self.hop_title.set("Selecione um salto")
            self.hop_detail.set("Respostas e variação observada neste TTL.")
            return
        self.hop_title.set(f"TTL {stat.ttl}  •  {stat.current_kind}")
        addresses = " · ".join(sorted(stat.all_addresses, key=ipaddress.IPv4Address)) or "Nenhum"
        # Limita a exibição; todos os IPs observados ficam no CSV.
        if len(addresses)>135:
            addresses=addresses[:132]+"…"
        self.hop_detail.set(f"IPs observados: {addresses}\n"
                            f"Último ciclo: {stat.current_received}/{stat.current_sent} respostas • "
                            f"Erros locais: {stat.errors} • Variações: {stat.changes}")
        samples = [reply for _,reply in stat.history]
        w,h = canvas.winfo_width(),canvas.winfo_height()
        if w < 20 or h < 20 or not samples:
            return
        scale = max(1.0,max((r.rtt for r in samples if r.rtt is not None),default=0))
        top,bottom=12,h-7
        canvas.create_text(4,2,text=f"{scale:g} ms",anchor="nw",fill=MUTED,font=("Segoe UI",7))
        step=(w-12)/len(samples)
        for i,r in enumerate(samples):
            x=6+(i+.5)*step
            if r.kind == "ERRO":
                color=BLUE
                height=4
            elif not r.response:
                color=AMBER
                height=max(2,bottom-top)
            elif r.rtt is not None:
                color=GREEN
                height=max(2,r.rtt/scale*(bottom-top))
            else:
                color=GREY
                height=3
            canvas.create_rectangle(x-step*.28,bottom-height,x+step*.28,bottom,fill=color,outline="")

    def hop_menu(self, event):
        iid = self.tree.identify_row(event.y)
        if not iid:
            return
        self.tree.selection_set(iid)
        h = self.hops.get(int(iid))
        if not h:
            return
        menu = tk.Menu(self, tearoff=False, bg=PANEL, fg=INK, activebackground="#244a78", activeforeground=INK)
        if h.current_addresses:
            for address in h.current_addresses[:8]:
                menu.add_command(label=f"Copiar {address}", command=lambda a=address:self.owner.copy_ip(a))
        else:
            menu.add_command(label="Sem IP para copiar", state="disabled")
        try:
            menu.tk_popup(event.x_root,event.y_root)
        finally:
            menu.grab_release()
        return "break"

    def export(self):
        if not self.hops:
            return
        folder = filedialog.askdirectory(title="Pasta para os relatórios do traceroute",parent=self)
        if not folder:
            return
        suffix = f"{self.target.replace('.','-')}_{wall_now().strftime('%Y%m%d_%H%M%S_%f')}"
        summary = Path(folder)/f"traceroute_resumo_{suffix}.csv"
        changes = Path(folder)/f"traceroute_variacoes_{suffix}.csv"
        samples = Path(folder)/f"traceroute_amostras_{suffix}.csv"
        try:
            with summary.open("w",newline="",encoding="utf-8-sig") as f:
                writer=csv.writer(f,delimiter=";")
                writer.writerow(["Destino","Inicio_sessao","TTL","IPs_ultimo_ciclo","IPs_observados",
                                 "Status","Ultimo_ciclo_do_hop","Na_ultima_rota_completa","Enviados_validos",
                                 "Respostas","Sem_resposta","Perda_resposta_pct","RTT_ultimo_ms",
                                 "RTT_media_ms","RTT_min_ms","RTT_max_ms","Delta_RTT_medio_mesmo_IP_ms",
                                 "Variacoes_IPs","Erros_locais","Ultimo_detalhe","Motor","Sondas_TTL"])
                for ttl,h in sorted(self.hops.items()):
                    writer.writerow([self.target,timestamp(self.start_wall),ttl," | ".join(h.current_addresses),
                                     " | ".join(sorted(h.all_addresses,key=ipaddress.IPv4Address)),h.current_kind,
                                     h.last_cycle,"SIM" if self.last_completed_cycle and ttl<=self.last_completed_limit else "NÃO",
                                     h.sent,h.received,h.sent-h.received,decimal(h.loss),decimal(h.last),decimal(h.average),
                                     decimal(h.minimum),decimal(h.maximum),decimal(h.variation),h.changes,h.errors,h.last_detail,
                                     self.engine_name,self.attempts])
            with changes.open("w",newline="",encoding="utf-8-sig") as f:
                writer=csv.writer(f,delimiter=";")
                writer.writerow(["Data_hora","Destino","Ciclo","TTL","Respondentes_anteriores","Respondentes_atuais"])
                for dt,cycle,ttl,before,after in self.changes:
                    writer.writerow([timestamp(dt),self.target,cycle,ttl," | ".join(before)," | ".join(after)])
            with samples.open("w",newline="",encoding="utf-8-sig") as f:
                writer=csv.writer(f,delimiter=";")
                writer.writerow(["Data_hora","Destino","Ciclo","TTL","Respondente","Resultado","RTT_ms","Detalhe"])
                for ttl,h in sorted(self.hops.items()):
                    # Até 100 últimas amostras por TTL; resumo acumula toda a sessão.
                    for cycle,r in h.history:
                        writer.writerow([timestamp(r.wall),self.target,cycle,ttl,r.address or "",r.kind,decimal(r.rtt),r.detail])
            messagebox.showinfo("Relatórios salvos",f"Arquivos gerados em:\n{folder}\n\n"
                                f"{summary.name}\n{changes.name}\n{samples.name}",parent=self)
        except OSError as exc:
            messagebox.showerror("Erro ao exportar",str(exc),parent=self)

    def close(self):
        if self.closed:
            return
        self.closed = True
        self.stop_event.set()
        if self.poll_job is not None:
            self.after_cancel(self.poll_job)
        if self.start_job is not None:
            self.after_cancel(self.start_job)
        if self in self.owner.trace_windows:
            self.owner.trace_windows.remove(self)
        self.destroy()


TCP_MAX_WINDOWS = 6
TCP_RATE = 10
TCP_PACER = TracePacer(TCP_RATE)
TCP_ACTIVE = set()
TCP_LOCK = threading.Lock()
TCP_COLORS = {"ABERTA": GREEN, "RECUSADA": RED, "TIMEOUT": AMBER,
              "INACESSÍVEL": AMBER, "ERRO LOCAL": BLUE}


def parse_tcp_endpoint(value):
    try:
        ip, port = value.strip().rsplit(":", 1)
        ip = str(ipaddress.IPv4Address(ip.strip()))
        if not re.fullmatch(r"[0-9]{1,5}", port.strip()):
            raise ValueError
        port = int(port)
        if not 1 <= port <= 65535:
            raise ValueError
        return ip, port
    except ValueError:
        raise ValueError("Informe IPv4:porta (1–65535), por exemplo 192.168.1.10:443.") from None


@dataclass(frozen=True)
class TcpReply:
    kind: str
    rtt: float | None
    wall: datetime
    mono: float
    detail: str


def tcp_probe(ip, port, timeout_ms, stop):
    """Handshake TCP com cancelamento rápido e sem subprocessos ou dados de aplicação."""
    start = time.monotonic()
    def result(code):
        if stop.is_set():
            return None
        now = time.monotonic()
        if code in (0, errno.EISCONN, 10056):
            kind, detail = "ABERTA", "Conexão TCP estabelecida"
        elif code in (errno.ECONNREFUSED, 10061):
            kind, detail = "RECUSADA", "Conexão recusada (RST/rejeição); não indica queda ICMP"
        elif code in (errno.ETIMEDOUT, 10060):
            kind, detail = "TIMEOUT", "Sem conexão dentro do prazo; possível filtro ou perda"
        elif code in (errno.ENETUNREACH, errno.EHOSTUNREACH, getattr(errno, "EHOSTDOWN", -1), 10051, 10064, 10065):
            kind, detail = "INACESSÍVEL", "Rede ou destino inacessível"
        else:
            kind, detail = "ERRO LOCAL", "Erro do socket/ambiente"
        return TcpReply(kind, (now-start)*1000 if kind == "ABERTA" else None,
                        wall_now(), now, detail + (f" (código {code})" if code else ""))
    pending = {errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY, errno.EINTR, 10035, 10036, 10037, 10004}
    if stop.is_set():
        return None
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setblocking(False)
            code = sock.connect_ex((ip, port))
            if code not in pending:
                return result(code)
            deadline = start + timeout_ms/1000
            while not stop.is_set():
                remaining = deadline-time.monotonic()
                if remaining <= 0:
                    return result(errno.ETIMEDOUT)
                _, ready, errors = select.select([], [sock], [sock], min(.05, remaining))
                if ready or errors:
                    code = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                    if code not in pending:
                        return result(code)
            return None
    except OSError as exc:
        code = getattr(exc, "winerror", None) or exc.errno
        return result(code if code is not None else -2)


def tcp_worker(ip, port, interval, timeout, continuous, stop, results):
    endpoint = (ip, port)
    registered = False
    try:
        with TCP_LOCK:
            if endpoint in TCP_ACTIVE:
                raise RuntimeError("Já existe um TCP Ping em execução para esta combinação de IP e porta.")
            if len(TCP_ACTIVE) >= TCP_MAX_WINDOWS:
                raise RuntimeError("Limite de sessões TCP ativas; aguarde a parada de outra sessão.")
            TCP_ACTIVE.add(endpoint)
            registered = True
        while not stop.is_set() and TCP_PACER.acquire(stop):
            start = time.monotonic()
            reply = tcp_probe(ip, port, timeout, stop)
            if reply is None:
                break
            results.put(("sample", reply))
            if not continuous or stop.wait(max(.05, interval-(time.monotonic()-start))):
                break
    except Exception as exc:
        results.put(("error", str(exc)))
    finally:
        if registered:
            with TCP_LOCK:
                TCP_ACTIVE.discard(endpoint)
        results.put(("finished", None))


class TcpStats:
    def __init__(self, endpoint, confirm):
        self.host = Host(endpoint)
        self.confirm = confirm
        self.counts = {kind: 0 for kind in TCP_COLORS}
        self.samples = deque(maxlen=1000)
        self.last = None
        self.total = 0

    def apply(self, reply):
        self.total += 1
        self.last = reply
        self.counts[reply.kind] += 1
        event = self.host.apply(Probe(self.host.ip, reply.kind == "ABERTA", reply.rtt, reply.wall,
                                     reply.mono, reply.detail if reply.kind == "ERRO LOCAL" else "", reply.kind),
                                self.confirm)
        self.samples.append((self.total, reply, event))
        return event

    def state(self):
        h = self.host
        if self.last is None:
            return "AGUARDANDO", MUTED
        if self.last.kind == "ERRO LOCAL":
            return "ERRO LOCAL", BLUE
        if h.state == "CAIU":
            return "INDISPONÍVEL", RED
        if h.state == "VALIDANDO":
            return f"VALIDANDO {h.consecutive_losses}/{self.confirm}", AMBER
        return self.last.kind, TCP_COLORS[self.last.kind]


class TcpWindow(tk.Toplevel):
    """Diagnóstico por IP:porta; estatísticas e thread independentes do ICMP/MTR."""
    def __init__(self, owner, ip=""):
        super().__init__(owner)
        self.owner = owner
        self.title("NetWatch • TCP Ping")
        self.iconphoto(False, *owner.app_icons.values())
        self.configure(bg=BG)
        self.geometry("1000x720")
        self.minsize(880, 650)
        self.closed = self.running = self.stopping = False
        self.stop_event = threading.Event()
        self.results = queue.Queue()
        self.stats = TcpStats("", 3)
        self.target_var = tk.StringVar(value=f"{ip}:443" if ip else "")
        self.interval_var = tk.StringVar(value="1")
        self.timeout_var = tk.StringVar(value="1500")
        self.confirm_var = tk.StringVar(value="3")
        self.continuous_var = tk.BooleanVar(value=True)
        self.message = tk.StringVar(value="Informe o destino e inicie o teste de conexão.")
        self.status = tk.StringVar(value="●  PRONTO")
        self.start_wall = None
        self.build_ui()
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.poll_job = self.after(100, self.poll)
        self.entries[0].focus_set()
        if ip:
            self.entries[0].selection_range(len(ip)+1, "end")

    def build_ui(self):
        label, panel = self.owner.label, self.owner.panel
        outer = tk.Frame(self, bg=BG, padx=14, pady=10)
        outer.pack(fill="both", expand=True)
        outer.columnconfigure(0, weight=1)
        outer.rowconfigure(3, weight=1)
        header = tk.Frame(outer, bg=BG)
        header.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        tk.Label(header, image=self.owner.app_icons[32], bg=BG, bd=0).pack(side="left", padx=(0,9))
        label(header, "TCP Ping", size=22, bold=True, bg=BG).pack(side="left")
        self.status_label = label(header, color=MUTED, bold=True, bg=BG, textvariable=self.status)
        self.status_label.pack(side="left", padx=14)
        self.export_btn = ttk.Button(header, text="Exportar CSV", command=self.export, state="disabled")
        self.export_btn.pack(side="right")
        self.stop_btn = ttk.Button(header, text="■  Parar", style="Stop.TButton", command=self.stop, state="disabled")
        self.stop_btn.pack(side="right", padx=8)
        self.start_btn = tk.Button(header, text="Iniciar", command=self.start, bg="#2366d2", fg=INK,
                                  font=("Segoe UI",10), relief="flat", bd=0, padx=15, pady=8,
                                  activebackground=BLUE, activeforeground=INK)
        self.start_btn.pack(side="right")
        config = panel(outer,padx=10,pady=7)
        config.grid(row=1,column=0,sticky="ew",pady=(0,8))
        config.columnconfigure(0,weight=1)
        self.entries = []
        for i,(title,var,width) in enumerate((("Destino IPv4:porta",self.target_var,25),
                                              ("Intervalo (s)",self.interval_var,8),
                                              ("Timeout (ms)",self.timeout_var,9),
                                              ("Falhas p/queda",self.confirm_var,8))):
            label(config,title,color=MUTED,size=9).grid(row=0,column=i,sticky="w",padx=(0,10))
            entry = ttk.Entry(config,textvariable=var,width=width)
            entry.grid(row=1,column=i,sticky="ew",padx=(0,10),pady=(3,0))
            self.entries.append(entry)
        self.continuous_check = ttk.Checkbutton(config,text="Contínuo",variable=self.continuous_var)
        self.continuous_check.grid(row=1,column=4,sticky="w")
        self.entries[0].bind("<Return>",lambda _: self.start())
        label(config,"Conexão TCP sem dados de aplicação • independente do ICMP e MTR.",color=MUTED,size=9).grid(row=2,column=0,columnspan=5,sticky="w",pady=(6,0))
        cards = tk.Frame(outer,bg=BG)
        cards.grid(row=2,column=0,sticky="ew",pady=(0,8))
        self.metrics, self.metric_labels = {},{}
        keys = (("state","Estado da porta"),("last","Último RTT"),("avg","RTT médio"),
                ("avail","Conexões OK (%)"),("rx","OK / Tentativas"),("drops","Quedas confirmadas"))
        for i,(key,title) in enumerate(keys):
            cards.columnconfigure(i,weight=1,uniform="tcp")
            box = panel(cards,padx=8,pady=6)
            box.grid(row=0,column=i,sticky="nsew",padx=(0,7 if i<len(keys)-1 else 0))
            label(box,title,color=MUTED,size=9).pack(anchor="w")
            var = self.metrics[key] = tk.StringVar(value="—")
            lab = self.metric_labels[key] = label(box,color=INK,size=12 if key=="state" else 17,bold=True,textvariable=var)
            lab.pack(anchor="w")
        content = panel(outer,padx=10,pady=8)
        content.grid(row=3,column=0,sticky="nsew")
        content.rowconfigure(1,weight=1)
        content.columnconfigure(0,weight=1)
        toolbar = tk.Frame(content,bg=PANEL)
        toolbar.grid(row=0,column=0,sticky="ew",pady=(0,6))
        label(toolbar,"Histórico de conexões",size=13,bold=True).pack(side="left")
        self.count_var = tk.StringVar(value="0 tentativas")
        label(toolbar,color=MUTED,size=9,textvariable=self.count_var).pack(side="right")
        frame = tk.Frame(content,bg=PANEL)
        frame.grid(row=1,column=0,sticky="nsew")
        columns = ("time","result","rtt","event","detail")
        self.tree = ttk.Treeview(frame,columns=columns,show="headings",height=4)
        for col,title,width in zip(columns,("Data / hora","Resultado","RTT (ms)","Evento","Detalhe"),(145,115,80,125,320)):
            self.tree.heading(col,text=title)
            self.tree.column(col,width=width,minwidth=65,anchor="w" if col in ("time","detail") else "center",stretch=col=="detail")
        scroll = ttk.Scrollbar(frame,orient="vertical",command=self.tree.yview)
        scroll.pack(side="right",fill="y")
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(fill="both",expand=True)
        for kind,col in TCP_COLORS.items():
            self.tree.tag_configure(kind,foreground=col)
        self.chart_title = tk.StringVar(value="RTT da conexão • últimas 100 amostras")
        label(content,size=11,bold=True,textvariable=self.chart_title).grid(row=2,column=0,sticky="w",pady=(8,4))
        self.chart = tk.Canvas(content,height=95,bg=BG,highlightbackground=LINE,highlightthickness=1)
        self.chart.grid(row=3,column=0,sticky="ew")
        self.chart.bind("<Configure>",lambda _: self.draw_chart())
        label(content,"Verde: conexão OK   •   Amarelo/vermelho: falhas TCP   •   Azul: erro local",color=MUTED,size=9).grid(row=4,column=0,sticky="w",pady=(4,0))
        label(outer,color=MUTED,bg=BG,textvariable=self.message,anchor="w",size=9).grid(row=4,column=0,sticky="ew",pady=(7,0))
        self.refresh()

    def start(self):
        if self.running or self.closed:
            return
        try:
            ip,port = parse_tcp_endpoint(self.target_var.get())
            interval = float(self.interval_var.get().replace(",","."))
            timeout = int(self.timeout_var.get())
            confirm = int(self.confirm_var.get())
            if not (.5 <= interval <= 3600 and 100 <= timeout <= 30000 and 1 <= confirm <= 20):
                raise ValueError("Intervalo: 0,5–3600 s; timeout: 100–30000 ms; falhas: 1–20.")
        except ValueError as exc:
            messagebox.showerror("Configuração TCP",str(exc),parent=self)
            return
        with TCP_LOCK:
            duplicate = (ip,port) in TCP_ACTIVE
        if duplicate:
            messagebox.showinfo("TCP Ping","Já existe um teste em execução para este destino IP:porta.",parent=self)
            return
        self.target_var.set(f"{ip}:{port}")
        self.stats = TcpStats(f"{ip}:{port}",confirm)
        self.start_wall = wall_now()
        self.config_values = (interval,timeout,confirm,self.continuous_var.get())
        self.tree.delete(*self.tree.get_children())
        self.results = queue.Queue()
        self.stop_event = threading.Event()
        self.running = True
        self.stopping = False
        for widget in (*self.entries,self.continuous_check,self.start_btn):
            widget.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.export_btn.configure(state="disabled")
        self.status.set("●  TESTANDO")
        self.status_label.configure(fg=GREEN)
        self.message.set(f"Monitorando {ip}:{port} • taxa compartilhada TCP: até {TCP_RATE} conexões/s")
        self.refresh()
        self.worker = threading.Thread(target=tcp_worker,args=(ip,port,interval,timeout,self.config_values[3],self.stop_event,self.results),daemon=True)
        self.worker.start()

    def stop(self):
        if self.running:
            self.stopping = True
            self.stop_event.set()
            self.stop_btn.configure(state="disabled")
            self.status.set("●  PARANDO")

    def poll(self):
        if self.closed:
            return
        changed = False
        for _ in range(100):
            try:
                kind,value = self.results.get_nowait()
            except queue.Empty:
                break
            if kind == "sample":
                event = self.stats.apply(value)
                self.tree.insert("",0,values=(value.wall.strftime("%d/%m %H:%M:%S.%f")[:-3],value.kind,decimal(value.rtt) or "—",
                    event.kind if event else "—",value.detail),tags=(value.kind,))
                children = self.tree.get_children()
                if len(children)>250:
                    self.tree.delete(*children[250:])
                self.export_btn.configure(state="normal")
                if event and event.kind in ("QUEDA","RECUPERADO"):
                    self.message.set(f"{event.wall:%H:%M:%S} • {self.stats.host.ip}: {'porta indisponível' if event.kind=='QUEDA' else 'porta recuperada'}")
                changed = True
            elif kind == "error":
                self.message.set(value)
            elif kind == "finished":
                self.running = self.stopping = False
                self.status.set("●  PARADO")
                self.status_label.configure(fg=MUTED)
                if self.message.get().startswith("Monitorando "):
                    self.message.set(f"Sessão encerrada • {self.stats.host.ip} • {self.stats.total} amostras")
                for widget in (*self.entries,self.continuous_check,self.start_btn):
                    widget.configure(state="normal")
                self.stop_btn.configure(state="disabled")
        if changed:
            self.refresh()
        self.poll_job = self.after(100,self.poll)

    def refresh(self):
        h = self.stats.host
        state,color = self.stats.state()
        self.metrics["state"].set(state)
        self.metric_labels["state"].configure(fg=color)
        self.metrics["last"].set(f"{decimal(h.last_latency)} ms" if self.stats.last and self.stats.last.kind=="ABERTA" else "—")
        self.metrics["avg"].set(f"{decimal(h.average)} ms" if h.average is not None else "—")
        self.metrics["avail"].set(f"{decimal(100*h.received/h.sent)}%" if h.sent else "—")
        self.metrics["rx"].set(f"{h.received} / {h.sent}")
        self.metrics["drops"].set(str(h.outages))
        counts = self.stats.counts
        self.count_var.set(f"Recusadas: {counts['RECUSADA']}  |  Timeout: {counts['TIMEOUT']}  |  Inacessíveis: {counts['INACESSÍVEL']}  |  Erros: {counts['ERRO LOCAL']}")
        self.chart_title.set(f"RTT da conexão • últimas 100 amostras   |   Mín./Máx.: {decimal(h.min_latency) or '—'} / {decimal(h.max_latency) or '—'} ms")
        self.draw_chart()

    def draw_chart(self):
        c = self.chart
        c.delete("all")
        w, height = max(20,c.winfo_width()),max(20,c.winfo_height())
        samples = list(self.stats.samples)[-100:]
        if not samples:
            c.create_text(w/2,height/2,text="Sem amostras",fill=MUTED)
            return
        ceiling = max(1,max((r.rtt or 0 for _,r,_ in samples),default=0))
        bottom,top = height-12,19
        c.create_text(5,3,text=f"{decimal(ceiling)} ms",anchor="nw",fill=MUTED,font=("Segoe UI",8))
        c.create_line(5,bottom,w-5,bottom,fill=LINE)
        prev = None
        for i,(_,r,_) in enumerate(samples):
            x = 8+(w-16)*i/max(1,len(samples)-1)
            if r.kind=="ABERTA":
                y = bottom-(bottom-top)*r.rtt/ceiling
                if prev is not None:
                    c.create_line(*prev,x,y,fill=GREEN,width=2)
                c.create_oval(x-2,y-2,x+2,y+2,fill=GREEN,outline="")
                prev = (x,y)
            else:
                c.create_line(x,bottom-8,x,bottom,fill=TCP_COLORS[r.kind],width=2)
                prev = None

    def export(self):
        if not self.stats.total:
            return
        path = filedialog.asksaveasfilename(parent=self,title="Salvar relatório TCP Ping",defaultextension=".csv",
                    initialfile=f"tcp_{self.stats.host.ip.replace(':','_')}_{wall_now():%Y%m%d_%H%M%S}.csv",filetypes=[("CSV","*.csv")])
        if not path:
            return
        h = self.stats.host
        try:
            with open(path,"w",newline="",encoding="utf-8-sig") as f:
                writer = csv.writer(f,delimiter=";")
                writer.writerow(["Destino","Início","Estado","Conexões_OK","Tentativas_válidas","Disponibilidade_pct","RTT_min_ms","RTT_médio_ms","RTT_max_ms","Quedas","Erros_locais","Recusadas","Timeout","Inacessíveis","Intervalo_s","Timeout_ms","Falhas_para_confirmar","Contínuo","Amostras_retidas"])
                writer.writerow([h.ip,timestamp(self.start_wall),self.stats.state()[0],h.received,h.sent,decimal(100*h.received/h.sent if h.sent else None),decimal(h.min_latency),decimal(h.average),decimal(h.max_latency),h.outages,h.monitor_errors,self.stats.counts["RECUSADA"],self.stats.counts["TIMEOUT"],self.stats.counts["INACESSÍVEL"],*self.config_values,len(self.stats.samples)])
                writer.writerow([])
                writer.writerow(["Amostra","Data_hora","Destino","Resultado","RTT_ms","Evento","Duração_queda_s","Detalhe"])
                for index,r,event in self.stats.samples:
                    writer.writerow([index,r.wall.isoformat(sep=" ",timespec="milliseconds"),h.ip,r.kind,decimal(r.rtt),event.kind if event else "",decimal(event.outage_seconds) if event else "",r.detail])
            self.message.set(f"Relatório exportado: {Path(path).name}")
        except OSError as exc:
            messagebox.showerror("Erro ao exportar",str(exc),parent=self)

    def close(self):
        if self.closed:
            return
        self.closed = True
        self.stop_event.set()
        self.after_cancel(self.poll_job)
        if self in self.owner.tcp_windows:
            self.owner.tcp_windows.remove(self)
        self.destroy()


class ProcessResources:
    """CPU do processo e memória residente, sem psutil no executável.
    CPU usa o total de CPUs lógicas, como no Gerenciador de Tarefas.
    """
    def __init__(self):
        self.cpus = max(1, os.cpu_count() or 1)
        self.last_wall = time.monotonic()
        self.last_cpu = time.process_time()
        self.read_rss = self._rss_reader()

    @staticmethod
    def _rss_reader():
        if SYSTEM == "Windows":
            try:
                class Counters(ctypes.Structure):
                    _fields_ = [
                        ("cb", ctypes.c_uint32), ("PageFaultCount", ctypes.c_uint32),
                        ("PeakWorkingSetSize", ctypes.c_size_t),
                        ("WorkingSetSize", ctypes.c_size_t),
                        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                        ("PagefileUsage", ctypes.c_size_t),
                        ("PeakPagefileUsage", ctypes.c_size_t),
                    ]
                kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True)
                psapi = ctypes.WinDLL("psapi.dll", use_last_error=True)
                get_process = kernel.GetCurrentProcess
                get_process.argtypes = []
                get_process.restype = ctypes.c_void_p
                get_mem = psapi.GetProcessMemoryInfo
                get_mem.argtypes = [ctypes.c_void_p, ctypes.POINTER(Counters), ctypes.c_uint32]
                get_mem.restype = ctypes.c_int
                handle = get_process()
                counters = Counters()
                counters.cb = ctypes.sizeof(Counters)
                def windows_rss():
                    if get_mem(handle, ctypes.byref(counters), counters.cb):
                        return int(counters.WorkingSetSize)
                    return None
                return windows_rss
            except (OSError, AttributeError):
                return lambda: None
        if SYSTEM == "Linux":
            def linux_rss():
                try:
                    with open("/proc/self/statm", encoding="ascii") as f:
                        return int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")
                except (OSError, ValueError, IndexError):
                    return None
            return linux_rss
        # Sistemas não suportados: não exibir pico histórico como consumo atual.
        return lambda: None

    def sample(self):
        wall, cpu = time.monotonic(), time.process_time()
        elapsed = max(0.001, wall-self.last_wall)
        pct = max(0, 100*(cpu-self.last_cpu)/elapsed/self.cpus)
        self.last_wall, self.last_cpu = wall, cpu
        return pct, self.read_rss()


class PingMonitor(tk.Tk):
    def __init__(self):
        set_windows_app_identity()
        super().__init__()
        self.title("NetWatch 3.5 • Monitor ICMP")
        # Mantém as referências vivas; Tk seleciona a resolução adequada.
        self.app_icons = {size: tk.PhotoImage(master=self, data=png)
                          for size, png in APP_ICON_PNG.items()}
        self.iconphoto(True, *self.app_icons.values())
        width = min(1420, max(1100, self.winfo_screenwidth()-36))
        height = min(850, max(720, self.winfo_screenheight()-85))
        self.geometry(f"{width}x{height}")
        self.minsize(1100, 720)
        self.configure(bg=BG)
        self.trace_windows = []
        self.tcp_windows = []
        self.coordinator = ProbeCoordinator()
        self.resources = ProcessResources()
        self.context_menu = None
        self.context_ip = None
        self.hosts: dict[str, Host] = {}
        self.host_ips = []
        self.priority_ips = set()
        self.priority_commands = queue.Queue()
        self.scheduler_info = {}
        self.critical_interval = 1.0
        self.adaptive_mode = True
        self.events: list[Event] = []
        self.results = queue.Queue()
        self.stop_event = threading.Event()
        self.running = False
        self.stopping = False
        self.worker = None
        self.session_start = None
        self.session_end_mono = None
        self.checked_ips = set()
        self.probe_count = 0
        self.probe_rate = 0.0
        self.rate_sample_count = 0
        self.rate_sample_time = time.monotonic()
        self.rate_samples = deque(maxlen=5)
        self.confirm_failures = DEFAULT_CONFIRM_FAILURES
        self.rate_limit = DEFAULT_RATE
        self.discovery_interval = DEFAULT_DISCOVERY
        self.active_interval = 2.0
        self.engine_name = "Automático"
        self.engine_workers = 0
        self.selected_ip = None
        self.page = 0
        self.map_page = 0
        self.map_ips = []
        self.map_items = {}
        self.map_cache = {}
        self.map_signature = None
        self.visible_ips = []
        self.filtered_ips = []
        self.cached_rows = {}
        self.dirty = set()
        self.filter_dirty = True
        self.sort_column = "ip"
        self.sort_reverse = False
        self.last_sort = 0
        self.notifications = []
        self.notification_job = None
        self.toast = None
        self.toast_ips = []
        self.toast_title = None
        self.toast_detail = None
        self.stats_dirty = True
        self.map_dirty = True
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.build_ui()
        self.after(80, self.poll)
        self.after(200, self.render)
        self.after(1000, self.tick)

    def style_ui(self):
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure(".", font=("Segoe UI", 10), background=BG, foreground=INK)
        style.configure("TFrame", background=BG)
        style.configure("Panel.TFrame", background=PANEL)
        style.configure("TLabel", background=BG, foreground=INK)
        style.configure("Panel.TLabel", background=PANEL, foreground=INK)
        style.configure("Muted.Panel.TLabel", background=PANEL, foreground=MUTED)
        style.configure("Muted.TLabel", foreground=MUTED)
        style.configure("Header.TLabel", font=("Segoe UI", 23, "bold"))
        style.configure("Section.TLabel", background=PANEL, font=("Segoe UI", 12, "bold"))
        style.configure("TButton", background=FIELD, foreground=INK, bordercolor=LINE,
                        lightcolor=FIELD, darkcolor=FIELD, padding=(11, 7), relief="flat")
        style.map("TButton", background=[("active", LINE), ("disabled", PANEL)],
                  foreground=[("disabled", GREY)])
        style.configure("Small.TButton", padding=(5, 1))
        style.configure("Stop.TButton", background="#542634", foreground="#ffb7bf",
                        padding=(13, 8), bordercolor="#542634")
        style.map("Stop.TButton", background=[("active", "#783242"), ("disabled", PANEL)])
        style.configure("TEntry", fieldbackground=FIELD, foreground=INK, insertcolor=INK,
                        bordercolor=LINE, lightcolor=FIELD, darkcolor=FIELD, padding=5)
        style.map("TEntry", fieldbackground=[("disabled", PANEL)],
                  foreground=[("disabled", MUTED)])
        style.configure("TCombobox", fieldbackground=FIELD, selectbackground=FIELD,
                        selectforeground=INK, foreground=INK, background=FIELD,
                        arrowcolor=MUTED, bordercolor=LINE, padding=5)
        style.map("TCombobox", fieldbackground=[("readonly", FIELD)], foreground=[("readonly", INK)])
        self.option_add("*TCombobox*Listbox.background", FIELD)
        self.option_add("*TCombobox*Listbox.foreground", INK)
        self.option_add("*TCombobox*Listbox.selectBackground", "#25528b")
        style.configure("TCheckbutton", background=PANEL, foreground=MUTED)
        style.map("TCheckbutton", background=[("active", PANEL)], indicatorcolor=[("selected", BLUE)])
        style.configure("Treeview", rowheight=29, background=PANEL, fieldbackground=PANEL,
                        foreground=INK, borderwidth=0, font=("Segoe UI", 10))
        style.configure("Treeview.Heading", background=FIELD, foreground=MUTED,
                        bordercolor=LINE, relief="flat", padding=7, font=("Segoe UI", 9, "bold"))
        style.map("Treeview.Heading", background=[("active", LINE)])
        style.map("Treeview", background=[("selected", "#244a78")], foreground=[("selected", INK)])
        for orient in ("Vertical", "Horizontal"):
            style.configure(f"{orient}.TScrollbar", background=LINE, troughcolor=PANEL,
                            arrowcolor=MUTED, bordercolor=PANEL, lightcolor=LINE, darkcolor=LINE)
        style.configure("Horizontal.TProgressbar", background=BLUE, troughcolor=FIELD,
                        bordercolor=PANEL, lightcolor=BLUE, darkcolor=BLUE, thickness=5)

    def panel(self, parent, **kwargs):
        return tk.Frame(parent, bg=PANEL, highlightbackground=LINE, highlightthickness=1, **kwargs)

    def label(self, parent, text="", color=INK, size=10, bold=False, bg=PANEL, **kw):
        return tk.Label(parent, text=text, fg=color, bg=bg,
                        font=("Segoe UI", size, "bold" if bold else "normal"), **kw)

    def build_ui(self):
        self.style_ui()
        outer = tk.Frame(self, bg=BG, padx=16, pady=10)
        outer.pack(fill="both", expand=True)
        outer.columnconfigure(0, weight=1)
        outer.rowconfigure(3, weight=1)

        header = tk.Frame(outer, bg=BG)
        header.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        self.header_icon = tk.Label(header, image=self.app_icons[32], bg=BG, bd=0)
        self.header_icon.pack(side="left", padx=(0, 10))
        self.label(header, "NetWatch 3.5", size=24, bold=True, bg=BG).pack(side="left")
        self.mode_label = self.label(header, "●  PARADO", color=MUTED, size=10, bold=True, bg=BG)
        self.mode_label.pack(side="left", padx=20)
        self.resource_var = tk.StringVar(value="CPU —   |   RAM —")
        self.label(header, color=MUTED, size=10, bg=BG, textvariable=self.resource_var).pack(side="left")
        self.export_btn = ttk.Button(header, text="Exportar CSV", command=self.export, state="disabled")
        self.export_btn.pack(side="right")
        self.trace_btn = ttk.Button(header, text="Traceroute", command=lambda: self.open_trace(self.selected_ip or "", False))
        self.trace_btn.pack(side="right", padx=(7,0))
        self.stop_btn = ttk.Button(header, text="■  Parar", style="Stop.TButton", command=self.stop, state="disabled")
        self.stop_btn.pack(side="right", padx=8)
        self.start_btn = tk.Button(header, text="Iniciar", command=self.start,
                                   bg="#2366d2", fg=INK, activebackground=BLUE, activeforeground=INK,
                                   relief="flat", borderwidth=0, highlightthickness=0,
                                   font=("Segoe UI", 10), padx=17, pady=9, width=10)
        self.start_btn.pack(side="right")

        self.target_var = tk.StringVar(value="192.168.1.0/24")
        self.interval_var = tk.StringVar(value="2")
        self.timeout_var = tk.StringVar(value="1500")
        self.parallel_var = tk.StringVar(value="64")
        self.failures_var = tk.StringVar(value=str(DEFAULT_CONFIRM_FAILURES))
        self.rate_var = tk.StringVar(value=str(DEFAULT_RATE))
        self.discovery_var = tk.StringVar(value=str(int(DEFAULT_DISCOVERY)))
        self.adaptive_var = tk.BooleanVar(value=True)
        self.priority_input_var = tk.StringVar()
        self.critical_interval_var = tk.StringVar(value="1")
        self.priority_count_var = tk.StringVar(value="0 críticos")
        self.alert_var = tk.BooleanVar(value=True)
        self.sound_var = tk.BooleanVar(value=True)
        config = self.panel(outer, padx=12, pady=6)
        config.grid(row=1, column=0, sticky="ew", pady=(0, 7))
        self.config_entries = []
        for i, (label, var, width) in enumerate([
            ("Rede CIDR ou IPs", self.target_var, 23), ("Ativos (s)", self.interval_var, 6),
            ("Timeout (ms)", self.timeout_var, 7), ("Máx. conc.", self.parallel_var, 6),
            ("Falhas p/queda", self.failures_var, 6), ("Máx. pings/s", self.rate_var, 6),
            ("Busca IPs (s)", self.discovery_var, 6)
        ]):
            self.label(config, label, color=MUTED, size=9).grid(row=0, column=i, sticky="w", padx=(0, 12))
            e = ttk.Entry(config, textvariable=var, width=width)
            e.grid(row=1, column=i, sticky="ew", padx=(0, 12), pady=(4, 0))
            self.config_entries.append(e)
        config.columnconfigure(0, weight=1)
        ttk.Checkbutton(config, text="Alertas", variable=self.alert_var).grid(row=1, column=7, padx=(5, 8), sticky="w")
        ttk.Checkbutton(config, text="Som", variable=self.sound_var).grid(row=1, column=8, sticky="w")
        extras = tk.Frame(config, bg=PANEL)
        extras.grid(row=2, column=0, columnspan=9, sticky="ew", pady=(7,0))
        self.adaptive_check = ttk.Checkbutton(extras, text="Controle adaptativo", variable=self.adaptive_var)
        self.adaptive_check.pack(side="left")
        self.profile_btn = ttk.Button(extras, text="Perfil /19", style="Small.TButton", command=self.apply_large_profile)
        self.profile_btn.pack(side="left", padx=(9,13))
        self.label(extras, "IPs críticos (IP ou CIDR)", color=MUTED, size=9).pack(side="left")
        self.priority_entry = ttk.Entry(extras, textvariable=self.priority_input_var, width=20)
        self.priority_entry.pack(side="left", fill="x", expand=True,padx=(6,9))
        self.label(extras, "Críticos (s)", color=MUTED, size=9).pack(side="left")
        self.critical_entry = ttk.Entry(extras, textvariable=self.critical_interval_var, width=5)
        self.critical_entry.pack(side="left", padx=(6,9))
        self.label(extras, color=AMBER, size=9, textvariable=self.priority_count_var).pack(side="left")
        self.config_entries.extend((self.priority_entry,self.critical_entry))

        cards = tk.Frame(outer, bg=BG)
        cards.grid(row=2, column=0, sticky="ew", pady=(0, 8))
        self.stat_vars = {}
        for i, (key, name, color) in enumerate([
            ("total", "IPs monitorados", INK),
            ("online", "Online", GREEN),
            ("down", "Queda confirmada", RED),
            ("suspect", "Validando", AMBER),
            ("never", "Nunca respondeu", MUTED),
            ("errors", "Aguardando / erro", BLUE),
            ("events", "Quedas registradas", RED),
        ]):
            cards.columnconfigure(i, weight=1, uniform="stats")
            cell = self.panel(cards, padx=11, pady=4)
            cell.grid(row=0, column=i, sticky="nsew", padx=(0, 8 if i < 6 else 0))
            self.label(cell, name, color=MUTED, size=9).pack(anchor="w")
            var = self.stat_vars[key] = tk.StringVar(value="0")
            self.label(cell, color=color, size=21, bold=True, textvariable=var).pack(anchor="w")

        content = tk.Frame(outer, bg=BG)
        content.grid(row=3, column=0, sticky="nsew")
        content.columnconfigure(0, weight=1)
        content.columnconfigure(1, weight=0, minsize=335)
        content.rowconfigure(0, weight=1)

        left = self.panel(content, padx=10, pady=10)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        right = self.panel(content, padx=10, pady=10)
        right.grid(row=0, column=1, sticky="nsew")

        toolbar = tk.Frame(left, bg=PANEL)
        left.columnconfigure(0, weight=1)
        left.rowconfigure(1, weight=1)
        toolbar.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        self.label(toolbar, "Dispositivos", size=13, bold=True).pack(side="left")
        ttk.Button(toolbar, text="TCP Ping", style="Small.TButton",
                   command=lambda: self.open_tcp(self.selected_ip or "")).pack(side="left", padx=8)
        self.search_var = tk.StringVar()
        self.filter_var = tk.StringVar(value="Todos")
        ttk.Combobox(toolbar, width=15, state="readonly", textvariable=self.filter_var,
                     values=("Todos", "Críticos", "ONLINE", "VALIDANDO", "CAIU", "SEM RESPOSTA", "AGUARDANDO", "ERRO")).pack(side="right")
        ttk.Entry(toolbar, textvariable=self.search_var, width=15).pack(side="right", padx=(5, 8))
        self.label(toolbar, "Buscar IP", color=MUTED, size=9).pack(side="right")
        self.search_var.trace_add("write", self.filter_changed)
        self.filter_var.trace_add("write", self.filter_changed)

        tableframe = tk.Frame(left, bg=PANEL)
        tableframe.grid(row=1, column=0, sticky="nsew")
        columns = ("ip", "state", "rtt", "avg", "loss", "txrx", "outage")
        headings = ("Endereço IP", "Status", "RTT ms", "Média ms", "Perda %", "Rx / Tx", "Em queda")
        widths = (126, 116, 72, 74, 68, 84, 88)
        self.headings = dict(zip(columns, headings))
        self.tree = ttk.Treeview(tableframe, columns=columns, show="headings", selectmode="browse", height=5)
        for c, title, w in zip(columns, headings, widths):
            self.tree.heading(c, text=title, command=lambda key=c: self.sort_by(key))
            self.tree.column(c, width=w, minwidth=60, anchor="w" if c in ("ip", "state") else "center",
                             stretch=c in ("ip", "state"))
        vs = ttk.Scrollbar(tableframe, orient="vertical", command=self.tree.yview)
        vs.pack(side="right", fill="y")
        self.tree.configure(yscrollcommand=vs.set)
        self.tree.pack(fill="both", expand=True)
        for state, fg in STATE_COLOR.items():
            self.tree.tag_configure(state, foreground=fg if state not in ("SEM RESPOSTA", "AGUARDANDO") else MUTED)
        self.tree.tag_configure("CAIU", background="#352331", foreground=RED)
        self.tree.tag_configure("VALIDANDO", background="#332d22", foreground=AMBER)
        self.tree.bind("<<TreeviewSelect>>", self.on_select)
        self.tree.bind("<Button-3>", self.tree_context)
        self.tree.bind("<Shift-F10>", self.keyboard_context)

        pagebar = tk.Frame(left, bg=PANEL)
        pagebar.grid(row=2, column=0, sticky="ew", pady=(7, 0))
        self.page_var = tk.StringVar(value="0 IPs")
        self.label(pagebar, color=MUTED, size=9, textvariable=self.page_var).pack(side="left")
        self.next_btn = ttk.Button(pagebar, text="›", width=3, style="Small.TButton", command=lambda: self.turn_page(1), state="disabled")
        self.next_btn.pack(side="right")
        self.prev_btn = ttk.Button(pagebar, text="‹", width=3, style="Small.TButton", command=lambda: self.turn_page(-1), state="disabled")
        self.prev_btn.pack(side="right", padx=5)

        maphead = tk.Frame(right, bg=PANEL)
        maphead.pack(fill="x")
        self.label(maphead, "Mapa de IPs", size=13, bold=True).pack(side="left")
        self.map_next = ttk.Button(maphead, text="›", width=2, style="Small.TButton", command=lambda: self.turn_map(1), state="disabled")
        self.map_next.pack(side="right")
        self.map_prev = ttk.Button(maphead, text="‹", width=2, style="Small.TButton", command=lambda: self.turn_map(-1), state="disabled")
        self.map_prev.pack(side="right", padx=4)
        self.map_caption = tk.StringVar(value="Nenhum IP monitorado")
        self.label(right, color=MUTED, size=9, textvariable=self.map_caption).pack(anchor="w", pady=(2, 5))
        self.map_canvas = tk.Canvas(right, width=307, height=64, bg=PANEL, highlightthickness=0)
        self.map_canvas.pack(fill="both", expand=True)
        self.map_canvas.bind("<Button-1>", self.map_click)
        self.map_canvas.bind("<Button-3>", self.map_context)
        self.map_canvas.bind("<Motion>", self.map_hover)
        self.map_canvas.bind("<Leave>", lambda _: self.map_hover_var.set("Clique em um IP para ver os detalhes"))
        self.map_canvas.bind("<Configure>", lambda _: setattr(self, "map_dirty", True))
        self.map_hover_var = tk.StringVar(value="Clique em um IP para ver os detalhes")
        self.label(right, color=MUTED, size=9, textvariable=self.map_hover_var).pack(anchor="w")
        legend = tk.Frame(right, bg=PANEL)
        legend.pack(fill="x", pady=(3, 4))
        for label, color in [("Ok", GREEN), ("Caiu", RED), ("Validando", AMBER), ("Sem resp.", GREY), ("Erro", BLUE)]:
            self.label(legend, "●", color=color, size=9).pack(side="left")
            self.label(legend, label, color=MUTED, size=8).pack(side="left", padx=(2, 4))
        tk.Frame(right, bg=LINE, height=1).pack(fill="x", pady=(0, 4))
        self.detail_ip = tk.StringVar(value="Selecione um IP")
        self.detail_status = self.label(right, "—", color=MUTED, size=10, bold=True)
        self.detail_status.pack(anchor="w")
        detail_head = tk.Frame(right,bg=PANEL)
        detail_head.pack(fill="x")
        self.detail_ip_widget = self.label(detail_head, size=16, bold=True, textvariable=self.detail_ip)
        self.detail_ip_widget.pack(side="left")
        self.detail_ip_widget.bind("<Button-3>", self.detail_context)
        self.trace_detail_btn = ttk.Button(detail_head, text="Traceroute", style="Small.TButton",
                                           command=lambda:self.open_trace(self.selected_ip,True),state="disabled")
        self.trace_detail_btn.pack(side="right")
        self.detail_text = tk.StringVar(value="Latência e perda por dispositivo")
        self.label(right, color=MUTED, size=9, textvariable=self.detail_text, justify="left", anchor="w").pack(fill="x", pady=(4, 3))
        self.label(right, "Últimas 100 amostras • amarelo = perda", size=9, color=MUTED).pack(anchor="w")
        self.chart = tk.Canvas(right, width=307, height=52, bg=BG, highlightbackground=LINE, highlightthickness=1)
        self.chart.pack(fill="x", pady=(4, 0))
        self.chart.bind("<Configure>", lambda _: self.draw_detail())

        tk.Frame(left, bg=LINE, height=1).grid(row=3, column=0, sticky="ew", pady=(7, 5))
        bottom = tk.Frame(left, bg=PANEL)
        bottom.grid(row=4, column=0, sticky="ew")
        eventhead = tk.Frame(bottom, bg=PANEL)
        eventhead.pack(fill="x")
        self.label(eventhead, "Histórico de eventos", size=11, bold=True).pack(side="left")
        self.event_count = tk.StringVar(value="0 eventos")
        self.label(eventhead, color=MUTED, size=9, textvariable=self.event_count).pack(side="right")
        logframe = tk.Frame(bottom, bg=PANEL)
        logframe.pack(fill="x", pady=(4, 0))
        self.log = ttk.Treeview(logframe, columns=("time", "event", "ip", "duration"), show="headings", height=2)
        for c, title, w in (("time", "Data e hora", 200), ("event", "Evento", 145),
                            ("ip", "IP", 170), ("duration", "Duração da queda", 170)):
            self.log.heading(c, text=title)
            self.log.column(c, width=w, anchor="w")
        sb = ttk.Scrollbar(logframe, orient="vertical", command=self.log.yview)
        sb.pack(side="right", fill="y")
        self.log.configure(yscrollcommand=sb.set)
        self.log.pack(fill="x", expand=True)
        self.log.tag_configure("QUEDA", foreground=RED)
        self.log.tag_configure("RECUPERADO", foreground=GREEN)

        foot = tk.Frame(outer, bg=BG)
        foot.grid(row=4, column=0, sticky="ew", pady=(6, 0))
        self.status_var = tk.StringVar(value="Pronto para iniciar")
        self.engine_var = tk.StringVar(value="ICMP automático")
        self.label(foot, color=MUTED, size=9, bg=BG, textvariable=self.status_var).pack(side="left")
        self.label(foot, color=MUTED, size=9, bg=BG, textvariable=self.engine_var).pack(side="right")
        self.progress = ttk.Progressbar(outer, mode="determinate")
        self.progress.grid(row=5, column=0, sticky="ew", pady=(3, 0))

    def apply_large_profile(self):
        if self.running:
            return
        # Perfil explícito: tetos, não rajadas; o controlador faz a rampa.
        self.parallel_var.set("256")
        self.rate_var.set("500")
        self.adaptive_var.set(True)
        self.status_var.set("Perfil /19: até 500 pings/s e 256 sondas simultâneas")

    def start(self):
        if self.running:
            return
        try:
            ips = parse_targets(self.target_var.get())
            interval = float(self.interval_var.get().replace(",", "."))
            timeout_ms = int(self.timeout_var.get())
            workers = int(self.parallel_var.get())
            confirm_failures = int(self.failures_var.get())
            rate_limit = int(self.rate_var.get())
            discovery = float(self.discovery_var.get().replace(",", "."))
            critical_interval = float(self.critical_interval_var.get().replace(",", "."))
            priority_ips = set(parse_targets(self.priority_input_var.get())) if self.priority_input_var.get().strip() else set()
            if not priority_ips.issubset(set(ips)):
                raise ValueError("Os IPs críticos precisam fazer parte da rede ou da lista monitorada.")
            if len(priority_ips) > MAX_PRIORITY_IPS:
                raise ValueError(f"Selecione no máximo {MAX_PRIORITY_IPS} IPs críticos.")
            if not math.isfinite(critical_interval) or not .2<=critical_interval<=3600:
                raise ValueError("Intervalo de IPs críticos: entre 0,2 e 3600 segundos.")
            if not math.isfinite(interval) or not 0.2 <= interval <= 3600:
                raise ValueError("Intervalo: entre 0,2 e 3600 segundos.")
            if not 100 <= timeout_ms <= 60000:
                raise ValueError("Timeout: entre 100 e 60000 ms.")
            if not 1 <= workers <= 256:
                raise ValueError("Paralelismo: entre 1 e 256.")
            if not 2 <= confirm_failures <= 10:
                raise ValueError("Falhas para confirmar queda: entre 2 e 10.")
            if not 1 <= rate_limit <= MAX_RATE:
                raise ValueError(f"Limite de pings por segundo: entre 1 e {MAX_RATE}.")
            if not math.isfinite(discovery) or not 1 <= discovery <= 3600:
                raise ValueError("Busca de IPs: entre 1 e 3600 segundos.")
        except ValueError as exc:
            messagebox.showerror("Configuração inválida", str(exc))
            return
        if self.hosts and not messagebox.askyesno("Nova sessão", "Uma nova sessão limpa o histórico atual. Deseja continuar?"):
            return
        try:
            engine = choose_engine()
        except (RuntimeError, OSError) as exc:
            messagebox.showerror("Motor ICMP", str(exc))
            return
        self.hosts = {ip: Host(ip) for ip in ips}
        self.host_ips = ips
        self.priority_ips = priority_ips
        self.priority_count_var.set(f"{len(self.priority_ips)} críticos")
        self.priority_commands = queue.Queue()
        self.scheduler_info = {}
        self.critical_interval = min(critical_interval, interval)
        self.critical_interval_var.set(f"{self.critical_interval:g}")
        self.adaptive_mode = bool(self.adaptive_var.get())
        self.events.clear()
        self.notifications.clear()
        self.toast_ips.clear()
        if self.notification_job is not None:
            self.after_cancel(self.notification_job)
            self.notification_job = None
        if self.toast and self.toast.winfo_exists():
            self.toast.destroy()
        for widget in (self.tree, self.log):
            children = widget.get_children()
            if children:
                widget.delete(*children)
        self.visible_ips = []
        self.cached_rows = {}
        self.filtered_ips = []
        self.dirty = set(ips)
        self.filter_dirty = self.map_dirty = self.stats_dirty = True
        self.page = self.map_page = 0
        self.selected_ip = ips[0]
        self.session_start = wall_now()
        self.session_end_mono = None
        self.checked_ips.clear()
        self.probe_count = self.rate_sample_count = 0
        self.probe_rate = 0.0
        self.rate_sample_time = time.monotonic()
        self.rate_samples.clear()
        self.confirm_failures = confirm_failures
        self.rate_limit = rate_limit
        self.discovery_interval = discovery
        self.active_interval = interval
        self.map_signature = None
        self.map_cache.clear()
        self.results = queue.Queue()
        self.stop_event = threading.Event()
        self.running = True
        self.stopping = False
        for entry in self.config_entries:
            entry.configure(state="disabled")
        self.adaptive_check.configure(state="disabled")
        self.profile_btn.configure(state="disabled")
        self.start_btn.pack_forget()
        self.stop_btn.configure(state="normal")
        self.export_btn.configure(state="normal")
        self.mode_label.configure(text="●  MONITORANDO", fg=GREEN)
        self.progress.configure(maximum=len(ips), value=0)
        self.status_var.set("Iniciando…")
        self.worker = threading.Thread(target=monitor_worker, daemon=True, args=(
            ips, workers, interval, timeout_ms, self.stop_event, self.results, engine,
            confirm_failures, rate_limit, discovery
        ), kwargs={"coordinator": self.coordinator,
                   "adaptive": self.adaptive_mode,
                   "initial_priorities": tuple(self.priority_ips),
                   "priority_commands": self.priority_commands,
                   "critical_interval": self.critical_interval})
        self.worker.start()

    def stop(self):
        if self.running:
            self.stopping = True
            self.stop_event.set()
            self.stop_btn.configure(state="disabled")
            self.mode_label.configure(text="●  PARANDO", fg=AMBER)
            self.status_var.set("Parando… aguardando somente os pings em andamento")

    def finish(self, ended):
        self.running = self.stopping = False
        self.session_end_mono = ended
        for entry in self.config_entries:
            entry.configure(state="normal")
        self.adaptive_check.configure(state="normal")
        self.profile_btn.configure(state="normal")
        self.start_btn.pack(side="right")
        self.stop_btn.configure(state="disabled")
        self.mode_label.configure(text="●  PARADO", fg=MUTED)
        self.status_var.set("Monitoramento parado • histórico preservado")
        self.dirty.update(self.visible_ips)
        self.stats_dirty = True

    def at(self):
        return self.session_end_mono if self.session_end_mono is not None else time.monotonic()

    def filter_changed(self, *_):
        self.page = 0
        self.filter_dirty = True

    def sort_by(self, column):
        self.sort_reverse = not self.sort_reverse if self.sort_column == column else False
        self.sort_column = column
        self.page = 0
        self.filter_dirty = True
        for c, heading in self.headings.items():
            self.tree.heading(c, text=heading + ((" ↓" if self.sort_reverse else " ↑") if c == column else ""))

    def sort_key(self, host):
        def num(n): return -1 if n is None else n
        if self.sort_column == "ip":
            return int(ipaddress.IPv4Address(host.ip))
        if self.sort_column == "state": return host.state
        if self.sort_column == "rtt": return num(host.last_latency)
        if self.sort_column == "avg": return num(host.average)
        if self.sort_column == "loss": return num(host.loss)
        if self.sort_column == "txrx": return (host.received, host.sent)
        if self.sort_column == "outage": return num(host.outage(self.at()))
        return 0

    def turn_page(self, delta):
        self.page += delta
        self.filter_dirty = True

    def turn_map(self, delta):
        self.map_page += delta
        self.map_dirty = True

    def rebuild_filter(self):
        term = self.search_var.get().strip()
        selected = self.filter_var.get()
        hosts = [h for h in self.hosts.values() if term in h.ip and
                 (selected == "Todos" or (selected == "Críticos" and h.ip in self.priority_ips)
                  or h.state == selected)]
        if self.sort_column == "ip":
            if self.sort_reverse:
                hosts.reverse()
        else:
            hosts.sort(key=self.sort_key, reverse=self.sort_reverse)
        self.filtered_ips = [h.ip for h in hosts]
        pages = max(1, math.ceil(len(hosts)/PAGE_SIZE))
        self.page = max(0, min(self.page, pages-1))
        target = self.filtered_ips[self.page*PAGE_SIZE:(self.page+1)*PAGE_SIZE]
        if target != self.visible_ips:
            # Só troca as linhas quando a página/ordem/filtro muda.
            existing, wanted = set(self.visible_ips), set(target)
            old = self.tree.yview()[0] if self.visible_ips and existing == wanted else 0
            for ip in existing - wanted:
                self.tree.delete(ip)
                self.cached_rows.pop(ip, None)
            for i, ip in enumerate(target):
                if ip not in existing:
                    self.tree.insert("", i, iid=ip)
                else:
                    self.tree.move(ip, "", i)
            self.visible_ips = target
            self.dirty.update(target)
            self.tree.yview_moveto(old)
            if self.selected_ip in wanted:
                self.tree.selection_set(self.selected_ip)
        self.page_var.set(f"{len(hosts):,} IPs • Página {self.page+1}/{pages}".replace(",", "."))
        self.prev_btn.configure(state="normal" if self.page > 0 else "disabled")
        self.next_btn.configure(state="normal" if self.page+1 < pages else "disabled")
        self.filter_dirty = False
        self.last_sort = time.monotonic()

    def row_values(self, h):
        state = f"VALIDANDO {h.consecutive_losses}/{self.confirm_failures}" if h.state == "VALIDANDO" else h.state
        display_ip = f"★ {h.ip}" if h.ip in self.priority_ips else h.ip
        return (display_ip, state, decimal(h.last_latency) or "—", decimal(h.average) or "—",
                decimal(h.loss) or "—", f"{h.received} / {h.sent}", duration(h.outage(self.at())) or "—")

    def update_rows(self):
        for ip in self.visible_ips:
            if ip not in self.dirty:
                continue
            h = self.hosts[ip]
            values = self.row_values(h)
            if values != self.cached_rows.get(ip):
                self.tree.item(ip, values=values, tags=(h.state,))
                self.cached_rows[ip] = values

    def on_select(self, _=None):
        selected = self.tree.selection()
        if selected:
            ip = selected[0]
            if ip != self.selected_ip:
                self.selected_ip = ip
                self.map_dirty = True
                self.draw_detail()

    def open_trace(self, ip="", autostart=False):
        target = ip or ""
        # Reutiliza janela já aberta para o mesmo destino sem reiniciar a sessão.
        self.trace_windows[:] = [w for w in self.trace_windows if not w.closed and w.winfo_exists()]
        if target:
            for window in self.trace_windows:
                if window.target_var.get().strip() == target:
                    window.deiconify()
                    window.lift()
                    window.focus_set()
                    if autostart and not window.running and not window.hops and window.start_job is None:
                        window.start()
                    return window
        if len(self.trace_windows) >= TRACE_MAX_WINDOWS:
            messagebox.showinfo("Traceroute", f"Feche uma janela de traceroute antes de abrir outra "
                                f"(limite: {TRACE_MAX_WINDOWS} simultâneas).", parent=self)
            return None
        window = TraceWindow(self, target, autostart)
        self.trace_windows.append(window)
        window.lift()
        return window

    def open_tcp(self, ip=""):
        if len(self.tcp_windows) >= TCP_MAX_WINDOWS:
            messagebox.showinfo("TCP Ping", f"Limite de {TCP_MAX_WINDOWS} janelas TCP. Feche uma para abrir outra.", parent=self)
            return None
        window = TcpWindow(self, ip)
        self.tcp_windows.append(window)
        window.lift()
        return window

    def copy_ip(self, ip):
        if ip:
            self.clipboard_clear()
            self.clipboard_append(ip)

    def toggle_priority(self, ip):
        if not ip or ip not in self.hosts:
            return
        enabled = ip not in self.priority_ips
        if enabled and len(self.priority_ips) >= MAX_PRIORITY_IPS:
            messagebox.showinfo("IPs críticos",f"Limite de {MAX_PRIORITY_IPS} IPs críticos.",parent=self)
            return
        if enabled:
            self.priority_ips.add(ip)
        else:
            self.priority_ips.discard(ip)
        if self.running and not self.stopping:
            self.priority_commands.put((ip, enabled))
        self.priority_input_var.set(", ".join(sorted(self.priority_ips,key=ipaddress.IPv4Address)))
        self.priority_count_var.set(f"{len(self.priority_ips)} críticos")
        self.dirty.add(ip)
        self.filter_dirty = True
        self.map_dirty = True
        if self.selected_ip == ip:
            self.draw_detail()

    def show_ip_context(self, ip, x_root, y_root):
        if not ip or ip not in self.hosts:
            return
        self.context_ip = ip
        if self.context_menu is None:
            self.context_menu = tk.Menu(self, tearoff=False, bg=PANEL, fg=INK,
                                        activebackground="#244a78", activeforeground=INK)
        menu = self.context_menu
        menu.delete(0, "end")
        menu.add_command(label=f"Traceroute • {ip}", command=lambda a=ip: self.open_trace(a,True))
        menu.add_command(label="TCP Ping • testar porta…", command=lambda a=ip: self.open_tcp(a))
        menu.add_command(label="Remover prioridade" if ip in self.priority_ips else "★ Marcar como crítico",
                         command=lambda a=ip:self.toggle_priority(a), state="disabled" if self.stopping else "normal")
        menu.add_separator()
        menu.add_command(label="Copiar endereço IP", command=lambda a=ip:self.copy_ip(a))
        try:
            menu.tk_popup(x_root, y_root)
        finally:
            menu.grab_release()

    def tree_context(self, event):
        ip = self.tree.identify_row(event.y)
        if ip and ip in self.hosts:
            self.tree.selection_set(ip)
            self.tree.focus(ip)
            self.selected_ip = ip
            self.map_dirty = True
            self.draw_detail()
            self.show_ip_context(ip, event.x_root, event.y_root)
        return "break"

    def keyboard_context(self, event):
        ip = self.selected_ip
        if ip:
            self.show_ip_context(ip, self.tree.winfo_rootx()+35, self.tree.winfo_rooty()+35)
        return "break"

    def map_context(self, event):
        ip = self.map_index(event)
        if ip:
            self.map_click(event)
            self.show_ip_context(ip, event.x_root, event.y_root)
        return "break"

    def detail_context(self, event):
        self.show_ip_context(self.selected_ip, event.x_root, event.y_root)
        return "break"

    def map_index(self, event):
        w = max(1, self.map_canvas.winfo_width())
        h = max(1, self.map_canvas.winfo_height())
        col = int(event.x * 16 / w)
        row = int(event.y * 16 / h)
        i = row * 16 + col
        if 0 <= col < 16 and 0 <= row < 16 and i < len(self.map_ips):
            return self.map_ips[i]
        return None

    def map_hover(self, event):
        ip = self.map_index(event)
        if ip:
            h = self.hosts[ip]
            self.map_hover_var.set(f"{ip}  •  {h.state}  •  {decimal(h.last_latency) or '—'} ms")
        else:
            self.map_hover_var.set("Clique em um IP para ver os detalhes")

    def map_click(self, event):
        ip = self.map_index(event)
        if ip:
            self.selected_ip = ip
            if ip in self.filtered_ips:
                self.page = self.filtered_ips.index(ip) // PAGE_SIZE
                self.filter_dirty = True
                self.rebuild_filter()
                self.tree.selection_set(ip)
                self.tree.see(ip)
            self.map_dirty = True
            self.draw_detail()

    def draw_map(self):
        c = self.map_canvas
        pages = max(1, math.ceil(len(self.hosts)/PAGE_SIZE))
        self.map_page = max(0, min(self.map_page, pages-1))
        self.map_ips = self.host_ips[self.map_page*PAGE_SIZE:(self.map_page+1)*PAGE_SIZE]
        self.map_prev.configure(state="normal" if self.map_page > 0 else "disabled")
        self.map_next.configure(state="normal" if self.map_page+1 < pages else "disabled")
        signature = (tuple(self.map_ips), c.winfo_width(), c.winfo_height())
        full = signature != self.map_signature
        if full:
            self.map_signature = signature
            c.delete("all")
            self.map_items.clear()
            self.map_cache.clear()
        if not self.map_ips:
            self.map_caption.set("Nenhum IP monitorado")
            if full:
                c.create_text(c.winfo_width()/2, c.winfo_height()/2, text="Aguardando início",
                              fill=MUTED, font=("Segoe UI", 10))
            return
        if full:
            self.map_caption.set(f"{self.map_ips[0]} – {self.map_ips[-1]}   •   {self.map_page+1}/{pages}")
        w, h = c.winfo_width()/16, c.winfo_height()/16
        for i, ip in enumerate(self.map_ips):
            state = self.hosts[ip].state
            selected = ip == self.selected_ip
            critical = ip in self.priority_ips
            key = (state, selected, critical)
            if self.map_cache.get(ip) == key:
                continue
            style = dict(fill=STATE_FILL[state], outline=INK if selected else AMBER if critical else STATE_COLOR[state],
                         width=2 if selected or critical else 1)
            if full:
                col, row = i % 16, i//16
                x, y = col*w, row*h
                self.map_items[ip] = c.create_rectangle(x+1, y+1, x+w-1, y+h-1, **style)
            else:
                c.itemconfigure(self.map_items[ip], **style)
            self.map_cache[ip] = key

    def draw_detail(self):
        c = self.chart
        c.delete("all")
        h = self.hosts.get(self.selected_ip)
        if not h:
            self.trace_detail_btn.configure(state="disabled")
            self.detail_ip.set("Selecione um IP")
            self.detail_status.configure(text="—", fg=MUTED)
            self.detail_text.set("Latência e perda por dispositivo")
            return
        self.trace_detail_btn.configure(state="normal")
        self.detail_ip.set(("★ " if h.ip in self.priority_ips else "")+h.ip)
        state_label = f"VALIDANDO {h.consecutive_losses}/{self.confirm_failures}" if h.state == "VALIDANDO" else h.state
        self.detail_status.configure(text="●  " + state_label + ("  •  CRÍTICO" if h.ip in self.priority_ips else ""), fg=STATE_COLOR[h.state])
        if h.error:
            self.detail_text.set(h.error[:70])
        else:
            self.detail_text.set(f"RTT {decimal(h.last_latency) or '—'} ms   •   Perda {decimal(h.loss) or '—'}%\n"
                                 f"Rx/Tx {h.received}/{h.sent}   •   Quedas {h.outages}"
                                 f"\nMín/Máx {decimal(h.min_latency) or '—'}/{decimal(h.max_latency) or '—'} ms  •  Perdas rec. {h.unconfirmed_losses}")
        samples = list(h.history)
        w, height = max(20, c.winfo_width()), max(20, c.winfo_height())
        if not samples:
            c.create_text(w/2, height/2, text="Sem amostras", fill=MUTED, font=("Segoe UI", 9))
            return
        vmax = max(1, max((rtt for ok, rtt in samples if ok and rtt is not None), default=0))
        ytop, ybottom = 19, height-9
        c.create_text(5, 3, anchor="nw", text=f"{vmax:g} ms", fill=MUTED, font=("Segoe UI", 8))
        c.create_line(4, ybottom, w-4, ybottom, fill=LINE)
        step = (w-12)/max(1, len(samples))
        xstart = 6
        previous = None
        for i, (ok, rtt) in enumerate(samples):
            x = xstart + (i+0.5)*step
            if not ok:
                c.create_line(x, ytop, x, ybottom, fill=AMBER, width=min(8, max(1, step*0.7)))
                previous = None
            elif rtt is not None:
                y = ybottom - rtt/vmax * (ybottom-ytop)
                if previous is not None:
                    c.create_line(*previous, x, y, fill=GREEN, width=2)
                c.create_oval(x-1.5, y-1.5, x+1.5, y+1.5, fill=GREEN, outline="")
                previous = (x,y)
            else:
                c.create_oval(x-1, ybottom-1, x+1, ybottom+1, fill=BLUE, outline="")
                previous = None

    def update_stats(self):
        counts = dict(total=len(self.hosts), online=0, down=0, suspect=0, never=0, errors=0, events=0)
        for h in self.hosts.values():
            counts[{"ONLINE":"online", "CAIU":"down", "VALIDANDO":"suspect", "SEM RESPOSTA":"never",
                    "AGUARDANDO":"errors", "ERRO":"errors"}[h.state]] += 1
            counts["events"] += h.outages
        for key, value in counts.items():
            self.stat_vars[key].set(f"{value:,}".replace(",", "."))
        self.event_count.set(f"{len(self.events)} eventos")
        self.stats_dirty = False

    def add_event(self, event):
        self.events.append(event)
        self.log.insert("", 0, values=(event.wall.strftime("%d/%m/%Y %H:%M:%S"),
                        event.kind, event.ip, duration(event.outage_seconds) or "—"), tags=(event.kind,))
        if event.kind == "QUEDA" and self.alert_var.get():
            self.notifications.append(event.ip)
            if self.notification_job is None:
                self.notification_job = self.after(500, self.show_alert)

    def show_alert(self):
        self.notification_job = None
        # Não abre alerta atrasado para IP que já recuperou durante a espera.
        ips = list(dict.fromkeys(ip for ip in self.notifications
                                  if ip in self.hosts and self.hosts[ip].state == "CAIU"))
        self.notifications.clear()
        if not ips or not self.alert_var.get():
            return
        if self.sound_var.get():
            try:
                if SYSTEM == "Windows":
                    import winsound
                    winsound.MessageBeep(winsound.MB_ICONEXCLAMATION)
                else:
                    self.bell()
            except Exception:
                pass
        if self.toast and self.toast.winfo_exists():
            ips = list(dict.fromkeys([ip for ip in self.toast_ips
                                      if ip in self.hosts and self.hosts[ip].state == "CAIU"] + ips))
            self.toast.destroy()
        toast = self.toast = tk.Toplevel(self)
        toast.overrideredirect(True)
        toast.attributes("-topmost", True)
        toast.configure(bg="#542634", padx=14, pady=11)
        bar = tk.Frame(toast, bg="#542634")
        bar.pack(fill="x")
        self.toast_ips = ips[:]
        self.toast_title = self.label(bar, f"●  QUEDA ICMP CONFIRMADA • {len(ips)} IP(s)",
                                      color="#ffb7bf", size=12, bold=True, bg="#542634")
        self.toast_title.pack(side="left")
        tk.Button(bar, text="×", command=toast.destroy, bg="#542634", fg=INK, relief="flat").pack(side="right", padx=(12,0))
        self.toast_detail = self.label(toast, self.alert_detail(ips), bg="#542634", justify="left")
        self.toast_detail.pack(anchor="w", pady=(5,0))
        toast.update_idletasks()
        w,h = max(335,toast.winfo_reqwidth()),toast.winfo_reqheight()
        toast.geometry(f"{w}x{h}+{max(0,self.winfo_screenwidth()-w-25)}+{max(0,self.winfo_screenheight()-h-90)}")
        self.after(9000, lambda: toast.destroy() if toast.winfo_exists() else None)

    @staticmethod
    def alert_detail(ips):
        detail = "\n".join(", ".join(ips[i:i+2]) for i in range(0, min(len(ips), 10), 2))
        if len(ips) > 10:
            detail += f"\n+ {len(ips)-10} IP(s) — consulte o histórico."
        return detail

    def refresh_toast(self):
        # Uma notificação em tela acompanha a recuperação do IP.
        if not self.toast or not self.toast.winfo_exists():
            self.toast_ips.clear()
            return
        remaining = [ip for ip in self.toast_ips
                     if ip in self.hosts and self.hosts[ip].state == "CAIU"]
        if remaining == self.toast_ips:
            return
        self.toast_ips = remaining
        if not remaining:
            self.toast.destroy()
        else:
            self.toast_title.configure(text=f"●  QUEDA ICMP CONFIRMADA • {len(remaining)} IP(s)")
            self.toast_detail.configure(text=self.alert_detail(remaining))

    def poll(self):
        # Limite de tempo mantém os cliques responsivos até em redes maiores.
        deadline = time.perf_counter() + 0.035
        while time.perf_counter() < deadline:
            try:
                kind, value = self.results.get_nowait()
            except queue.Empty:
                break
            if kind == "engine":
                self.engine_name, self.engine_workers, limit = value
                self.engine_var.set(f"{self.engine_name}  |  {self.engine_workers} threads  |  máx. {limit} pings/s")
            elif kind == "scheduler":
                self.scheduler_info = value
                mode = "Auto" if value["adaptive"] else "Fixo"
                self.engine_var.set(f"{self.engine_name} | {mode} {value['rate']}/{self.rate_limit} p/s"
                                    f" | {value['parallel']}/{self.engine_workers} conc.")
            elif kind == "batch":
                for result in value:
                    h = self.hosts.get(result.ip)
                    if not h:
                        continue
                    previous = h.state
                    event = h.apply(result, self.confirm_failures)
                    self.dirty.add(h.ip)
                    self.checked_ips.add(h.ip)
                    self.probe_count += 1
                    self.stats_dirty = True
                    if h.state != previous:
                        if h.ip in self.toast_ips and h.state != "CAIU":
                            self.refresh_toast()
                        self.map_dirty = True
                        if self.filter_var.get() != "Todos" or self.sort_column == "state":
                            self.filter_dirty = True
                    if event:
                        self.add_event(event)
            elif kind == "error":
                messagebox.showerror("Erro no monitoramento", value)
            elif kind == "finished":
                self.finish(value)
        self.after(80, self.poll)

    def render(self):
        # Renderização desacoplada do motor de ping, no máximo cinco vezes/s.
        if self.filter_dirty or (self.dirty and self.sort_column != "ip" and time.monotonic()-self.last_sort >= 1):
            self.rebuild_filter()
        if self.dirty:
            self.update_rows()
            if self.selected_ip in self.dirty:
                self.draw_detail()
            self.dirty.clear()
        if self.map_dirty:
            self.draw_map()
            self.map_dirty = False
        if self.stats_dirty:
            self.update_stats()
            children = self.log.get_children()
            if len(children) > 500:
                self.log.delete(*children[500:])
        if self.running:
            total = len(self.hosts)
            checked = len(self.checked_ips)
            self.progress.configure(value=checked)
            if not self.stopping:
                mode = "Descoberta" if checked < total else "Monitorando"
                active_traces = self.coordinator.tracing_count()
                trace_status = f"  |  MTR: {active_traces}" if active_traces else ""
                self.status_var.set(f"{mode} • {checked}/{total} IPs  |  "
                                    f"~{self.probe_rate:.0f}/s  |  {len(self.priority_ips)} críticos"
                                    + trace_status)
        self.after(200, self.render)

    def tick(self):
        cpu, rss = self.resources.sample()
        ram = f"{rss/1048576:.1f} MiB" if rss is not None else "—"
        self.resource_var.set(f"CPU {cpu:.1f}%   |   RAM {ram}")
        if self.running:
            now = time.monotonic()
            self.rate_samples.append((self.probe_count-self.rate_sample_count, now-self.rate_sample_time))
            self.probe_rate = sum(n for n, _ in self.rate_samples)/max(0.001, sum(t for _, t in self.rate_samples))
            self.rate_sample_time, self.rate_sample_count = now, self.probe_count
            self.dirty.update(ip for ip in self.visible_ips if self.hosts[ip].down_mono is not None)
        self.after(1000, self.tick)

    def export(self):
        if not self.hosts:
            return
        folder = filedialog.askdirectory(title="Selecione a pasta dos relatórios")
        if not folder:
            return
        suffix = wall_now().strftime("%Y%m%d_%H%M%S_%f")
        summary = Path(folder)/f"ping_resumo_{suffix}.csv"
        events = Path(folder)/f"ping_eventos_{suffix}.csv"
        now = self.at()
        try:
            with summary.open("w", newline="", encoding="utf-8-sig") as f:
                writer = csv.writer(f, delimiter=";")
                writer.writerow(["IP","Status","Inicio_sessao","Ultima_verificacao","Ultima_resposta",
                                 "Enviados","Recebidos","Perdidos","Perda_pct","Ultimo_RTT_ms","Min_RTT_ms",
                                 "Media_RTT_ms","Max_RTT_ms","Quedas","Inicio_queda_atual","Queda_atual_s",
                                 "Indisponibilidade_observada_s","Erro","Motor_ICMP",
                                 "Falhas_consecutivas_validando","Perdas_recuperadas_sem_queda",
                                 "Erros_monitor","Ultimo_motivo","Confirmacao_queda_atual",
                                 "Falhas_para_confirmar","Intervalo_ativos_s","Intervalo_descoberta_s",
                                 "Limite_pings_s","Critico","Intervalo_criticos_s","Controle_adaptativo",
                                 "Limite_efetivo_ultimo_pings_s","Concorrencia_efetiva_ultima"])
                for h in self.hosts.values():
                    current = h.outage(now)
                    writer.writerow([h.ip,h.state,timestamp(self.session_start),timestamp(h.last_check),
                                     timestamp(h.last_response),h.sent,h.received,h.sent-h.received,
                                     decimal(h.loss),decimal(h.last_latency),decimal(h.min_latency),
                                     decimal(h.average),decimal(h.max_latency),h.outages,timestamp(h.down_at),
                                     decimal(current),decimal(h.total_outage+(current or 0)),h.error,self.engine_name,
                                     h.consecutive_losses,h.unconfirmed_losses,h.monitor_errors,h.last_reason,
                                     timestamp(h.confirmed_at),self.confirm_failures,decimal(self.active_interval),
                                     decimal(self.discovery_interval),self.rate_limit,
                                     "SIM" if h.ip in self.priority_ips else "NÃO",
                                     decimal(self.critical_interval),"SIM" if self.adaptive_mode else "NÃO",
                                     self.scheduler_info.get("rate",""),self.scheduler_info.get("parallel","")])
            with events.open("w", newline="", encoding="utf-8-sig") as f:
                writer=csv.writer(f,delimiter=";")
                writer.writerow(["Data_hora","IP","Evento","Duracao_queda_s","Primeira_falha","Falhas_para_confirmar"])
                for event in self.events:
                    writer.writerow([timestamp(event.wall),event.ip,event.kind,decimal(event.outage_seconds),
                                     timestamp(event.first_failure),event.failed_checks if event.failed_checks is not None else ""])
            messagebox.showinfo("Relatórios exportados",f"Arquivos gerados em:\n{folder}\n\n{summary.name}\n{events.name}")
        except OSError as exc:
            messagebox.showerror("Erro ao exportar",str(exc))

    def close(self):
        if self.running:
            self.stop_event.set()
        for window in self.trace_windows[:]:
            window.close()
        for window in self.tcp_windows[:]:
            window.close()
        self.destroy()


if __name__ == "__main__":
    PingMonitor().mainloop()
