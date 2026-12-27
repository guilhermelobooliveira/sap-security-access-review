#!/usr/bin/env python3
"""Offline, demonstrative SAP access-review report generator. Standard library only."""
from __future__ import annotations

import argparse
import csv
import os
import sys
import tempfile
from datetime import date
from pathlib import Path
from typing import Iterable

REQUIRED_COLUMNS = {"username", "locked", "valid_to", "last_logon", "roles"}
TRUE_VALUES = {"true", "yes", "y", "1", "x", "locked", "sim", "s"}
FALSE_VALUES = {"false", "no", "n", "0", "", "unlocked", "não", "nao"}
OUTPUT_COLUMNS = ["username", "full_name", "findings", "review_status"]


class ReviewError(ValueError):
    """Input/configuration error that should be shown without a traceback."""


def parse_date(value: str, field: str, row_num: int) -> date | None:
    value = value.strip()
    if not value:
        return None
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise ReviewError(f"Linha {row_num}: {field} deve usar YYYY-MM-DD (ou ficar vazio).") from exc


def parse_bool(value: str, row_num: int) -> bool:
    normalized = value.strip().casefold()
    if normalized in TRUE_VALUES:
        return True
    if normalized in FALSE_VALUES:
        return False
    raise ReviewError(f"Linha {row_num}: valor inválido para locked: {value!r}.")


def load_sensitive_roles(path: Path | None) -> set[str]:
    if path is None:
        return set()
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except OSError as exc:
        raise ReviewError(f"Não foi possível ler a lista de roles: {exc}") from exc
    roles = {line.strip().casefold() for line in lines if line.strip() and not line.lstrip().startswith("#")}
    return roles


def csv_safe(value: str) -> str:
    """Neutralize spreadsheet formula prefixes in exported text cells."""
    if value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


def review_rows(input_path: Path, reference_date: date, inactivity_days: int,
                sensitive_roles: set[str]) -> list[dict[str, str]]:
    if inactivity_days < 0:
        raise ReviewError("--inactivity-days deve ser zero ou maior.")
    try:
        with input_path.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            if not reader.fieldnames:
                raise ReviewError("O CSV de entrada está vazio ou não tem cabeçalho.")
            names = [name.strip() for name in reader.fieldnames]
            if len(names) != len(set(names)):
                raise ReviewError("O cabeçalho contém nomes de coluna duplicados.")
            missing = sorted(REQUIRED_COLUMNS - set(names))
            if missing:
                raise ReviewError("Colunas obrigatórias ausentes: " + ", ".join(missing))
            # Use normalized header names, while preserving optional full_name if present.
            reader.fieldnames = names
            rows: list[dict[str, str]] = []
            seen_users: set[str] = set()
            for row_num, row in enumerate(reader, start=2):
                if None in row:
                    raise ReviewError(f"Linha {row_num}: há campos além das colunas do cabeçalho.")
                if not any((value or "").strip() for value in row.values()):
                    continue
                username = (row.get("username") or "").strip()
                if not username:
                    raise ReviewError(f"Linha {row_num}: username não pode ficar vazio.")
                user_key = username.casefold()
                if user_key in seen_users:
                    raise ReviewError(f"Linha {row_num}: username duplicado: {username!r}.")
                seen_users.add(user_key)
                locked = parse_bool(row.get("locked") or "", row_num)
                valid_to = parse_date(row.get("valid_to") or "", "valid_to", row_num)
                last_logon = parse_date(row.get("last_logon") or "", "last_logon", row_num)
                role_values = [part.strip() for part in (row.get("roles") or "").split(";") if part.strip()]
                findings: list[str] = []
                if locked:
                    findings.append("USUARIO_BLOQUEADO")
                if valid_to is not None and valid_to < reference_date:
                    findings.append("CONTA_EXPIRADA")
                if last_logon is None:
                    findings.append("SEM_REGISTRO_DE_LOGIN")
                elif (reference_date - last_logon).days > inactivity_days:
                    findings.append("CONTA_INATIVA")
                matching = sorted({role for role in role_values if role.casefold() in sensitive_roles}, key=str.casefold)
                if matching:
                    findings.append("ROLE_SENSIVEL:" + ";".join(matching))
                rows.append({
                    "username": csv_safe(username),
                    "full_name": csv_safe((row.get("full_name") or "").strip()),
                    "findings": "|".join(findings) if findings else "SEM_ALERTAS_NAS_REGRAS_CONFIGURADAS",
                    "review_status": "REVISAR" if findings else "SEM_ALERTAS_NAS_REGRAS_CONFIGURADAS",
                })
    except OSError as exc:
        raise ReviewError(f"Não foi possível ler o CSV: {exc}") from exc
    return rows


def write_report(output_path: Path, rows: Iterable[dict[str, str]]) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    temp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="",
                                         dir=output_path.parent, prefix=f".{output_path.name}.",
                                         suffix=".tmp", delete=False) as handle:
            temp_name = handle.name
            writer = csv.DictWriter(handle, fieldnames=OUTPUT_COLUMNS, lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, output_path)
    except OSError:
        if temp_name:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
        raise


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Gera uma revisão demonstrativa de acessos a partir de CSV local; não se conecta ao SAP.")
    parser.add_argument("--input", required=True, type=Path, help="CSV sintético/de entrada")
    parser.add_argument("--output", required=True, type=Path, help="CSV de relatório a criar/substituir")
    parser.add_argument("--as-of", required=True, help="Data de referência YYYY-MM-DD")
    parser.add_argument("--inactivity-days", type=int, default=90,
                        help="Limite de inatividade em dias (padrão: 90; login mais antigo que esse limite é sinalizado)")
    parser.add_argument("--sensitive-roles", type=Path,
                        help="Arquivo UTF-8 com uma role sensível por linha; linhas começadas por # são ignoradas")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        reference_date = date.fromisoformat(args.as_of)
    except ValueError:
        parser.error("--as-of deve usar o formato YYYY-MM-DD")
    try:
        if args.input.resolve() == args.output.resolve():
            raise ReviewError("Entrada e saída não podem apontar para o mesmo arquivo.")
        roles = load_sensitive_roles(args.sensitive_roles)
        results = review_rows(args.input, reference_date, args.inactivity_days, roles)
        write_report(args.output, results)
    except ReviewError as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"Erro ao gravar relatório: {exc}", file=sys.stderr)
        return 2
    flagged = sum(row["review_status"] == "REVISAR" for row in results)
    print(f"Relatório criado: {args.output} | contas: {len(results)} | para revisão: {flagged}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
