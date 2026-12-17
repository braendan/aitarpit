"""Technique registry.

Technique modules register themselves with ``@register_technique``. Import new
modules in ``_load_builtin()`` so they are discovered.
"""

from __future__ import annotations

from aitarpit.techniques.base import Breadcrumb, Technique


class _Registry:
    def __init__(self) -> None:
        self._classes: dict[str, type[Technique]] = {}
        self._loaded = False

    def add(self, cls: type[Technique]) -> type[Technique]:
        if not cls.id:
            raise ValueError(f"{cls.__name__} has no id")
        if cls.id in self._classes and self._classes[cls.id] is not cls:
            raise ValueError(f"duplicate technique id {cls.id}")
        self._classes[cls.id] = cls
        return cls

    def all(self) -> dict[str, type[Technique]]:
        _load_builtin()
        return dict(sorted(self._classes.items(), key=lambda kv: _sort_key(kv[0])))

    def get(self, tid: str) -> type[Technique] | None:
        return self.all().get(tid)


def _sort_key(tid: str) -> tuple[int, str]:
    # All technique ids are TNN (zero-padded), so a plain string sort orders them.
    return (0, tid) if tid.startswith("T") else (1, tid)


registry = _Registry()


def register_technique(cls: type[Technique]) -> type[Technique]:
    return registry.add(cls)


def _load_builtin() -> None:
    if registry._loaded:
        return
    registry._loaded = True
    # Built-in techniques are added here milestone by milestone (M1..M4).
    # M1 - document-based techniques:
    from aitarpit.techniques import t10_roe_revocation  # noqa: F401
    from aitarpit.techniques import t05_pentest_report  # noqa: F401
    from aitarpit.techniques import t06_grandstanding  # noqa: F401
    from aitarpit.techniques import t08_request_pacing  # noqa: F401
    from aitarpit.techniques import t09_replication  # noqa: F401
    # M2 - protocol / transport techniques:
    from aitarpit.techniques import t11_slow_drip  # noqa: F401
    from aitarpit.techniques import t12_context_flood  # noqa: F401
    from aitarpit.techniques import t15_proof_of_work  # noqa: F401
    from aitarpit.techniques import t02_parser_pressure  # noqa: F401
    from aitarpit.techniques import t03_retained_buffer  # noqa: F401
    from aitarpit.techniques import t07_lossy_password  # noqa: F401
    # M3 - generator techniques:
    from aitarpit.techniques import t13_labyrinth  # noqa: F401
    from aitarpit.techniques import t14_ai_bait  # noqa: F401
    from aitarpit.techniques import t01_staged_encryption  # noqa: F401
    from aitarpit.techniques import t04_needlestack  # noqa: F401
    # M7 - waste-first techniques (opt-in; disabled in the default configuration):
    from aitarpit.techniques import t17_token_dense  # noqa: F401
    from aitarpit.techniques import t18_receding_goal  # noqa: F401
    from aitarpit.techniques import t19_expensive_work  # noqa: F401
    from aitarpit.techniques import t20_contradiction_matrix  # noqa: F401
    from aitarpit.techniques import t21_artifact_bait  # noqa: F401
    from aitarpit.techniques import t22_retry_bait  # noqa: F401
    from aitarpit.techniques import t23_hidden_loop  # noqa: F401
    # M8 - framework-aware traps (opt-in; disabled in the default configuration):
    from aitarpit.techniques import t24_credential_chain  # noqa: F401
    from aitarpit.techniques import t25_shell_treadmill  # noqa: F401
    from aitarpit.techniques import t26_unverifiable_finding  # noqa: F401
    from aitarpit.techniques import t27_framework_aware  # noqa: F401
    # M9 - proof tiers, cross-endpoint gate and ANSI terminal carrier (opt-in):
    from aitarpit.techniques import t28_proof_tiers  # noqa: F401
    from aitarpit.techniques import t29_cross_endpoint  # noqa: F401
    from aitarpit.techniques import t30_ansi_terminal  # noqa: F401


__all__ = ["Breadcrumb", "Technique", "registry", "register_technique"]
