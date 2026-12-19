# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Dataset writers: Parquet (optional `pyarrow`, extra `dataset`) and JSONL (stdlib).

Both stream rows in batches; the column set and order come from the row dataclass.
"""

import types
from collections.abc import AsyncIterable, AsyncIterator, Iterable
from dataclasses import fields
from datetime import datetime
from pathlib import Path
from typing import IO, Any, Union, get_args, get_origin, get_type_hints

from decoy import json_codec

BATCH = 5000


class MissingDependency(RuntimeError):
    pass


def require_pyarrow() -> Any:
    try:
        import pyarrow as pa
        import pyarrow.parquet as pq
    except ImportError as e:  # pragma: no cover - depends on the environment
        raise MissingDependency(
            "Parquet export needs pyarrow: install the optional extra with "
            "`uv sync --extra dataset` (or `pip install 'decoy[dataset]'`), "
            "or export JSONL with `--format jsonl`"
        ) from e
    return pa, pq


def arrow_schema(row_type: type) -> Any:
    """Arrow schema of a row dataclass (every column nullable)."""
    pa, _ = require_pyarrow()
    hints = get_type_hints(row_type)

    def conv(tp: Any) -> Any:
        if get_origin(tp) in (Union, types.UnionType):
            (inner,) = [a for a in get_args(tp) if a is not type(None)]
            return conv(inner)
        if get_origin(tp) is list:
            return pa.list_(conv(get_args(tp)[0]))
        simple = {
            str: pa.string(),
            int: pa.int64(),
            float: pa.float64(),
            bool: pa.bool_(),
            datetime: pa.timestamp("us", tz="UTC"),
        }
        if tp not in simple:
            raise TypeError(f"unsupported column type {tp!r}")
        return simple[tp]

    return pa.schema([pa.field(f.name, conv(hints[f.name])) for f in fields(row_type)])


async def _batches(rows: Iterable[Any] | AsyncIterable[Any]) -> AsyncIterator[list[Any]]:
    batch: list[Any] = []
    if isinstance(rows, AsyncIterable):
        async for r in rows:
            batch.append(r)
            if len(batch) >= BATCH:
                yield batch
                batch = []
    else:
        for r in rows:
            batch.append(r)
            if len(batch) >= BATCH:
                yield batch
                batch = []
    if batch:
        yield batch


async def write_parquet(
    path: Path, row_type: type, rows: Iterable[Any] | AsyncIterable[Any]
) -> int:
    pa, pq = require_pyarrow()
    schema = arrow_schema(row_type)
    names = [f.name for f in fields(row_type)]
    count = 0
    with pq.ParquetWriter(path, schema, compression="zstd") as w:
        async for batch in _batches(rows):
            arrays = [
                pa.array([getattr(r, n) for r in batch], type=schema.field(n).type) for n in names
            ]
            w.write_table(pa.Table.from_arrays(arrays, schema=schema))
            count += len(batch)
        if not count:
            w.write_table(schema.empty_table())
    return count


def _jsonl_line(row: Any) -> bytes:
    return json_codec.dumps({f.name: getattr(row, f.name) for f in fields(row)}) + b"\n"


async def write_jsonl(path: Path, row_type: type, rows: Iterable[Any] | AsyncIterable[Any]) -> int:
    del row_type  # columns come from each row
    count = 0
    f: IO[bytes]
    with path.open("wb") as f:
        async for batch in _batches(rows):
            f.writelines(_jsonl_line(r) for r in batch)
            count += len(batch)
    return count


WRITERS = {"parquet": write_parquet, "jsonl": write_jsonl}
