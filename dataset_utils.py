"""Prepare and partition the two PhiUSIIL columns used by the offline baseline."""

from hashlib import sha256
from pathlib import Path

import pandas as pd

from url_features import URLValidationError, parse_url


def load_dataset(path: Path) -> tuple[pd.DataFrame, pd.DataFrame, dict]:
    """Return eligible rows, a row-level exclusion ledger, and source counts."""
    if not path.is_file():
        raise FileNotFoundError(f"Dataset CSV is missing: {path}")
    header = pd.read_csv(path, nrows=0)
    if not {"URL", "label"}.issubset(header.columns):
        raise ValueError("Dataset must contain the case-sensitive URL and label columns.")
    rows = pd.read_csv(path, usecols=["URL", "label"], dtype=str, keep_default_na=False,
                       skip_blank_lines=False)
    if rows.empty:
        raise ValueError("Dataset contains no data records.")
    rows["source_record"] = rows.index + 1
    rows["label"] = rows["label"].str.strip()
    rows["url_key"] = rows["URL"].str.strip(" ")
    missing_url = rows["URL"].str.strip().eq("")
    missing_label = rows["label"].eq("")
    bad_label = ~rows["label"].isin(["0", "1"]) & ~missing_label

    reason = pd.Series("", index=rows.index)
    reason.loc[bad_label] = "unsupported_label"
    reason.loc[missing_label] = "missing_label"
    reason.loc[missing_url] = "missing_url"
    candidates = rows.loc[reason.eq("")]
    sizes = candidates.groupby("url_key", sort=False)["label"].agg(["size", "nunique"])
    conflicts = sizes.index[sizes["nunique"].gt(1)]
    reason.loc[candidates.index[candidates.url_key.isin(conflicts)]] = "conflicting_labels"
    consistent = rows.loc[reason.eq("")]
    reason.loc[consistent.index[consistent.url_key.duplicated()]] = "duplicate"
    audit = rows.loc[reason.ne(""), ["source_record", "label"]].assign(reason=reason)
    eligible = rows.loc[reason.eq(""), ["source_record", "URL", "label"]].copy()
    if eligible.empty:
        raise ValueError("No eligible labeled URLs remain after preprocessing.")
    eligible["label"] = eligible.label.astype(int)
    quality = {
        "loaded": len(rows), "source_columns": header.columns.tolist(),
        "original_phishing": int(rows.label.eq("0").sum()),
        "original_legitimate": int(rows.label.eq("1").sum()),
        "missing_url": int(missing_url.sum()), "missing_label": int(missing_label.sum()),
        "unsupported_label": int(bad_label.sum()),
        "duplicate_url_groups": int(sizes["size"].gt(1).sum()),
        "duplicate_excess_rows_including_conflicts": int((sizes["size"] - 1).sum()),
        "conflicting_url_groups": len(conflicts),
        "removed_by_reason": audit.reason.value_counts().to_dict(),
        "removed_total": len(audit), "eligible": len(eligible),
    }
    return eligible, audit, quality


def assign_partitions(rows: pd.DataFrame, seed: int) -> pd.DataFrame:
    """Group by offline registrable domain or host. Never use scores for selection."""
    groups, errors, partitions = [], [], []
    for url in rows.URL:
        try:
            features = parse_url(url)
            key = "host:" + (features.registered_domain or features.hostname)
            error = None
        except URLValidationError as exc:
            key = "invalid:" + url.strip(" ")
            error = str(exc)
        digest = sha256(f"{seed}\0{key}".encode("utf-8")).digest()
        groups.append(digest.hex())
        errors.append(error)
        # Hash groups into a stable 20% holdout, independent of row or sample order.
        partitions.append("test" if int.from_bytes(digest[:8], "big") < 2**64 // 5
                          else "development")
    return rows.assign(group_id=groups, validation_error=errors, partition=partitions)


def select_sample(pool: pd.DataFrame, per_class: int | None, seed: int,
                  development_only: bool = False) -> pd.DataFrame:
    pool = pool.sort_values("source_record")
    if development_only:
        pool = pool.loc[pool.partition.eq("development")]
    if per_class is None:
        return pool.copy()
    if per_class < 5:
        raise ValueError("Sample size per class must be at least 5 for the 80/20 split.")
    test_size = max(1, round(per_class * 0.2))
    selected = []
    for partition, count in (("development", per_class - test_size), ("test", test_size)):
        if development_only and partition == "test":
            continue
        for label in (0, 1):
            candidates = pool.loc[pool.partition.eq(partition) & pool.label.eq(label)]
            if len(candidates) < count:
                raise ValueError(f"{partition} label {label} has {len(candidates)} eligible "
                                 f"URLs, requires {count}. Use a smaller sample or --full.")
            selected.append(candidates.sample(n=count, random_state=seed))
    return pd.concat(selected).sort_values("source_record")
