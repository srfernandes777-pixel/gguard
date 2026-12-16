"""Verificação agendada do GGUARD: quando rodar, recuperar a perdida e lembrar a última.

Regras simples e previsíveis:

* **horário marcado** — todo dia ou um dia da semana, numa hora cheia;
* **perdeu o horário?** (PC desligado ou dormindo) — roda assim que a guarda
  ligar de novo, depois de alguns minutos para não pesar no boot;
* **na bateria** — espera a tomada (notebook), até no máximo 3 dias de atraso;
* ao ligar a agenda pela primeira vez, não roda na hora: espera o próximo horário
  (para isso existe o botão "Verificar agora");
* uma verificação interrompida (desligou o PC no meio) conta como não feita.

O estado fica em ``verificacao-agendada.json`` na pasta de dados.
"""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

FREQUENCIES = ("diaria", "semanal")
SCOPES = ("pastas", "computador")
WEEKDAY_NAMES = ("segunda", "terça", "quarta", "quinta", "sexta", "sábado", "domingo")
STATE_FILE = "verificacao-agendada.json"
MAX_BATTERY_DELAY = timedelta(days=3)


@dataclass(frozen=True)
class ScheduleConfig:
    enabled: bool = True
    frequency: str = "semanal"  # "diaria" | "semanal"
    weekday: int = 6  # 0 = segunda … 6 = domingo
    hour: int = 12
    scope: str = "pastas"  # "pastas" (vigiadas, completo) | "computador" (+ discos)

    def normalized(self) -> ScheduleConfig:
        return ScheduleConfig(
            enabled=bool(self.enabled),
            frequency=self.frequency if self.frequency in FREQUENCIES else "semanal",
            weekday=min(6, max(0, int(self.weekday))),
            hour=min(23, max(0, int(self.hour))),
            scope=self.scope if self.scope in SCOPES else "pastas",
        )

    def describe(self) -> str:
        if not self.enabled:
            return "desligada"
        when = (
            "todo dia"
            if self.frequency == "diaria"
            else f"toda {WEEKDAY_NAMES[self.weekday]}"
            if self.weekday < 5
            else f"todo {WEEKDAY_NAMES[self.weekday]}"
        )
        where = "computador inteiro" if self.scope == "computador" else "pastas vigiadas"
        return f"{when} às {self.hour:02d}h · {where}"


def last_slot(config: ScheduleConfig, now: datetime) -> datetime:
    """Horário marcado mais recente que já chegou (<= ``now``)."""
    config = config.normalized()
    slot = now.replace(hour=config.hour, minute=0, second=0, microsecond=0)
    if config.frequency == "diaria":
        return slot if slot <= now else slot - timedelta(days=1)
    slot -= timedelta(days=(now.weekday() - config.weekday) % 7)
    return slot if slot <= now else slot - timedelta(days=7)


def next_slot(config: ScheduleConfig, now: datetime) -> datetime:
    step = timedelta(days=1 if config.normalized().frequency == "diaria" else 7)
    return last_slot(config, now) + step


@dataclass
class ScheduleState:
    since: datetime | None = None  # quando a agenda passou a valer
    last_run: datetime | None = None  # última verificação COMPLETA
    last_summary: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "desde": self.since.isoformat(timespec="seconds") if self.since else None,
            "ultima": self.last_run.isoformat(timespec="seconds") if self.last_run else None,
            "resumo": self.last_summary,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScheduleState:
        def moment(value: object) -> datetime | None:
            if not isinstance(value, str):
                return None
            try:
                return datetime.fromisoformat(value)
            except ValueError:
                return None

        summary = data.get("resumo")
        return cls(
            since=moment(data.get("desde")),
            last_run=moment(data.get("ultima")),
            last_summary=summary if isinstance(summary, str) else None,
        )


def load_state(path: Path) -> ScheduleState:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ScheduleState()
    return ScheduleState.from_dict(data) if isinstance(data, dict) else ScheduleState()


def save_state(path: Path, state: ScheduleState) -> None:
    with contextlib.suppress(OSError):
        path.parent.mkdir(parents=True, exist_ok=True)
        handle, temporary = tempfile.mkstemp(prefix=".agenda-", dir=str(path.parent))
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as output:
                json.dump(state.to_dict(), output, ensure_ascii=False, indent=2)
            os.replace(temporary, path)
        except OSError:
            with contextlib.suppress(OSError):
                os.unlink(temporary)


def on_battery() -> bool:
    """Notebook fora da tomada? (``False`` quando não dá para saber.)"""
    try:
        import psutil

        battery = psutil.sensors_battery()
    except Exception:
        return False
    return battery is not None and battery.power_plugged is False


class Scheduler:
    def __init__(
        self,
        state_path: Path,
        *,
        clock: Callable[[], datetime] = datetime.now,
        battery: Callable[[], bool] = on_battery,
    ) -> None:
        self.state_path = state_path
        self._clock = clock
        self._battery = battery
        self.state = load_state(state_path)

    def pending_slot(self, config: ScheduleConfig) -> datetime | None:
        """Horário vencido ainda não cumprido (``None`` = nada a fazer)."""
        if not config.enabled:
            if self.state.since is not None:
                # Desligou: ao religar, conta do zero (não dispara atrasada de surpresa).
                self.state.since = None
                save_state(self.state_path, self.state)
            return None
        now = self._clock()
        if self.state.since is None:
            # Primeira vez: começa a contar agora, sem rodar de surpresa.
            self.state.since = now
            save_state(self.state_path, self.state)
            return None
        slot = last_slot(config, now)
        done = max(filter(None, (self.state.since, self.state.last_run)))
        return slot if slot > done else None

    def due(self, config: ScheduleConfig) -> bool:
        slot = self.pending_slot(config)
        if slot is None:
            return False
        return not (self._battery() and self._clock() - slot < MAX_BATTERY_DELAY)

    def mark_done(self, summary: str, when: datetime | None = None) -> None:
        self.state.last_run = when or self._clock()
        self.state.last_summary = summary
        save_state(self.state_path, self.state)

    def status(self, config: ScheduleConfig) -> dict[str, Any]:
        now = self._clock()
        pending = self.pending_slot(config)
        return {
            "agenda": config.describe(),
            "ativa": config.enabled,
            "ultima": self.state.to_dict()["ultima"],
            "resumo": self.state.last_summary,
            "proxima": (
                None
                if not config.enabled
                else (pending or next_slot(config, now)).isoformat(timespec="minutes")
            ),
            "atrasada": pending is not None,
        }
