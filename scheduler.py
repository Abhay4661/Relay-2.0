"""Lightweight background task scheduler for Relay 2.0 (stdlib only)."""

from __future__ import annotations

import json
import secrets
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable


class TaskScheduler:
    def __init__(self, store_path: Path, runner: Callable[[dict[str, Any]], dict[str, Any]]) -> None:
        self.store_path = store_path
        self.runner = runner
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.tasks: list[dict[str, Any]] = self._load()

    def _load(self) -> list[dict[str, Any]]:
        if not self.store_path.is_file():
            return []
        try:
            data = json.loads(self.store_path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except (OSError, json.JSONDecodeError):
            return []

    def _save(self) -> None:
        self.store_path.write_text(json.dumps(self.tasks, indent=2), encoding="utf-8")

    def list_tasks(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(t) for t in self.tasks]

    def add_task(
        self,
        name: str,
        prompt: str,
        schedule_type: str = "daily",
        daily_time: str = "09:00",
        interval_minutes: int = 60,
    ) -> dict[str, Any]:
        clean_name = name.strip() or "Scheduled Task"
        clean_prompt = prompt.strip()
        if not clean_prompt:
            raise ValueError("Task prompt cannot be empty.")
        stype = schedule_type if schedule_type in {"daily", "interval"} else "daily"
        if stype == "daily":
            parts = daily_time.strip().split(":")
            if len(parts) != 2 or not (parts[0].isdigit() and parts[1].isdigit()):
                raise ValueError("daily_time must be HH:MM (24-hour format).")
            hh, mm = int(parts[0]), int(parts[1])
            if not (0 <= hh <= 23 and 0 <= mm <= 59):
                raise ValueError("daily_time hour must be 00-23 and minute 00-59.")
            daily_time = f"{hh:02d}:{mm:02d}"
        interval = max(1, min(1440, int(interval_minutes or 60)))

        task = {
            "id": f"t-{secrets.token_hex(4)}",
            "name": clean_name,
            "prompt": clean_prompt,
            "schedule_type": stype,
            "daily_time": daily_time,
            "interval_minutes": interval,
            "enabled": True,
            "created_at": datetime.now().isoformat(timespec="seconds"),
            "last_run_at": "",
            "last_run_epoch": 0.0,
            "last_daily_date": "",
            "last_status": "never",
            "last_summary": "",
        }
        with self._lock:
            self.tasks.append(task)
            self._save()
        return dict(task)

    def toggle_task(self, task_id: str, enabled: bool) -> dict[str, Any]:
        with self._lock:
            for t in self.tasks:
                if t["id"] == task_id:
                    t["enabled"] = bool(enabled)
                    self._save()
                    return dict(t)
        raise ValueError("Schedule not found.")

    def delete_task(self, task_id: str) -> None:
        with self._lock:
            self.tasks = [t for t in self.tasks if t["id"] != task_id]
            self._save()

    def run_now(self, task_id: str) -> dict[str, Any]:
        with self._lock:
            target = next((t for t in self.tasks if t["id"] == task_id), None)
            if not target:
                raise ValueError("Schedule not found.")
            task_copy = dict(target)
        return self._execute_task(task_copy)

    def _execute_task(self, task_snapshot: dict[str, Any]) -> dict[str, Any]:
        now = datetime.now()
        try:
            res = self.runner(task_snapshot)
            status = "ok" if res.get("ok", True) else "error"
            summary = str(res.get("summary") or "")[:300]
        except Exception as exc:  # noqa: BLE001
            status = "error"
            summary = f"{type(exc).__name__}: {exc}"[:300]

        with self._lock:
            for t in self.tasks:
                if t["id"] == task_snapshot["id"]:
                    t["last_run_at"] = now.isoformat(timespec="seconds")
                    t["last_run_epoch"] = time.time()
                    t["last_daily_date"] = now.strftime("%Y-%m-%d")
                    t["last_status"] = status
                    t["last_summary"] = summary
                    self._save()
                    return dict(t)
        return {"id": task_snapshot["id"], "last_status": status, "last_summary": summary}

    def _is_due(self, task: dict[str, Any], now: datetime, epoch: float) -> bool:
        if not task.get("enabled"):
            return False
        if task.get("schedule_type") == "interval":
            interval_s = max(60, int(task.get("interval_minutes") or 60) * 60)
            last_ep = float(task.get("last_run_epoch") or 0.0)
            return (epoch - last_ep) >= interval_s
        # Daily schedule
        today = now.strftime("%Y-%m-%d")
        if task.get("last_daily_date") == today:
            return False
        hhmm = now.strftime("%H:%M")
        return hhmm == str(task.get("daily_time") or "09:00")

    def _loop(self) -> None:
        while not self._stop.wait(20.0):
            now = datetime.now()
            epoch = time.time()
            due: list[dict[str, Any]] = []
            with self._lock:
                for t in self.tasks:
                    if self._is_due(t, now, epoch):
                        # Mark last_daily_date optimistically so it doesn't double-fire in the same minute
                        if t.get("schedule_type") == "daily":
                            t["last_daily_date"] = now.strftime("%Y-%m-%d")
                        else:
                            t["last_run_epoch"] = epoch
                        due.append(dict(t))
                if due:
                    self._save()
            for task in due:
                if self._stop.is_set():
                    break
                self._execute_task(task)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="relay-scheduler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
