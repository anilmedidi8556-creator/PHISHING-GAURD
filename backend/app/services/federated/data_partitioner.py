"""
Federated Learning — Data Partitioner
Splits email and URL datasets into IID and non-IID partitions
for three simulated organisations (A, B, C).
"""

import os
import logging
from pathlib import Path
from typing import Literal

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

logger = logging.getLogger(__name__)

# Paths
ML_DATA_DIR = Path(__file__).resolve().parent.parent.parent / "ml" / "data"
FEDERATED_DATA_DIR = Path(__file__).resolve().parent.parent.parent / "ml" / "federated" / "client_data"
EMAIL_DATASET = ML_DATA_DIR / "email_phishing_dataset.csv"
URL_DATASET = ML_DATA_DIR / "malicious_url_dataset.csv"

ORG_NAMES = ["organisation_a", "organisation_b", "organisation_c"]


def _ensure_dirs():
    """Create output directories for each organisation."""
    for org in ORG_NAMES:
        (FEDERATED_DATA_DIR / org).mkdir(parents=True, exist_ok=True)


def _load_email_dataset() -> pd.DataFrame:
    """Load and validate the email phishing dataset."""
    df = pd.read_csv(EMAIL_DATASET)
    required_cols = {"sender", "subject", "body", "label"}
    if not required_cols.issubset(df.columns):
        raise ValueError(f"Email dataset missing columns: {required_cols - set(df.columns)}")
    df = df.dropna(subset=["body", "label"]).drop_duplicates(subset=["body"])
    df["label"] = df["label"].astype(int)
    return df.reset_index(drop=True)


def _load_url_dataset() -> pd.DataFrame:
    """Load and validate the URL dataset."""
    df = pd.read_csv(URL_DATASET)
    required_cols = {"url", "label"}
    if not required_cols.issubset(df.columns):
        raise ValueError(f"URL dataset missing columns: {required_cols - set(df.columns)}")
    df = df.dropna(subset=["url", "label"]).drop_duplicates(subset=["url"])
    df["label"] = df["label"].astype(int)
    return df.reset_index(drop=True)


def partition_iid(
    df: pd.DataFrame,
    n_clients: int = 3,
    seed: int = 42,
) -> list[pd.DataFrame]:
    """
    IID partitioning: stratified split into equal-sized partitions.
    Each client gets a balanced subset with similar label distribution.
    """
    rng = np.random.default_rng(seed)
    indices = np.arange(len(df))
    labels = df["label"].values

    # Stratified split
    partitions = [[] for _ in range(n_clients)]
    for label_val in np.unique(labels):
        label_indices = indices[labels == label_val]
        rng.shuffle(label_indices)
        splits = np.array_split(label_indices, n_clients)
        for i, split in enumerate(splits):
            partitions[i].extend(split.tolist())

    return [df.iloc[sorted(p)].reset_index(drop=True) for p in partitions]


def partition_non_iid(
    df: pd.DataFrame,
    n_clients: int = 3,
    seed: int = 42,
    skew_factor: float = 0.7,
) -> list[pd.DataFrame]:
    """
    Non-IID partitioning: skewed label distributions per organisation.
    One client gets a higher proportion of phishing (label=1),
    another gets more legitimate (label=0), the third is moderate.

    skew_factor: fraction of the majority class for the skewed clients.
    """
    rng = np.random.default_rng(seed)
    labels = df["label"].values
    idx_0 = np.where(labels == 0)[0].copy()
    idx_1 = np.where(labels == 1)[0].copy()
    rng.shuffle(idx_0)
    rng.shuffle(idx_1)

    n0, n1 = len(idx_0), len(idx_1)

    # Client 0: skewed toward phishing (label=1)
    c0_n1 = int(n1 * skew_factor)
    c0_n0 = int(n0 * (1 - skew_factor)) // 2
    # Client 1: skewed toward legitimate (label=0)
    c1_n0 = int(n0 * skew_factor)
    c1_n1 = int(n1 * (1 - skew_factor)) // 2
    # Client 2: gets the remainder
    c0_idx = np.concatenate([idx_1[:c0_n1], idx_0[:c0_n0]])
    c1_idx = np.concatenate([idx_0[c0_n0:c0_n0 + c1_n0], idx_1[c0_n1:c0_n1 + c1_n1]])
    c2_idx = np.concatenate([idx_0[c0_n0 + c1_n0:], idx_1[c0_n1 + c1_n1:]])

    partitions = []
    for idx_arr in [c0_idx, c1_idx, c2_idx]:
        rng.shuffle(idx_arr)
        partitions.append(df.iloc[sorted(idx_arr)].reset_index(drop=True))

    return partitions


def _split_train_val_test(
    df: pd.DataFrame, seed: int = 42
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Split a partition into train/val/test (70/15/15)."""
    if len(df) < 6:
        # Too small to split; use all for training
        return df, df.iloc[:0], df.iloc[:0]

    train_df, temp_df = train_test_split(
        df, test_size=0.3, random_state=seed, stratify=df["label"] if df["label"].nunique() > 1 else None
    )
    if len(temp_df) < 2:
        return train_df, temp_df, temp_df.iloc[:0]

    val_df, test_df = train_test_split(
        temp_df, test_size=0.5, random_state=seed,
        stratify=temp_df["label"] if temp_df["label"].nunique() > 1 else None
    )
    return train_df.reset_index(drop=True), val_df.reset_index(drop=True), test_df.reset_index(drop=True)


def run_partitioning(
    method: Literal["iid", "non_iid"] = "iid",
    seed: int = 42,
    skew_factor: float = 0.7,
) -> dict:
    """
    Main entry point: partition both email and URL datasets,
    save to disk, return metadata.
    """
    _ensure_dirs()
    metadata = {
        "method": method,
        "seed": seed,
        "organisations": {},
    }

    # Load datasets
    email_df = _load_email_dataset()
    url_df = _load_url_dataset()

    # Partition
    if method == "iid":
        email_parts = partition_iid(email_df, seed=seed)
        url_parts = partition_iid(url_df, seed=seed)
    else:
        email_parts = partition_non_iid(email_df, seed=seed, skew_factor=skew_factor)
        url_parts = partition_non_iid(url_df, seed=seed, skew_factor=skew_factor)

    for i, org_name in enumerate(ORG_NAMES):
        org_dir = FEDERATED_DATA_DIR / org_name
        org_meta: dict = {"email": {}, "url": {}}

        # Email data
        e_train, e_val, e_test = _split_train_val_test(email_parts[i], seed=seed)
        e_train.to_csv(org_dir / "email_train.csv", index=False)
        e_val.to_csv(org_dir / "email_val.csv", index=False)
        e_test.to_csv(org_dir / "email_test.csv", index=False)
        org_meta["email"] = {
            "total": len(email_parts[i]),
            "train": len(e_train),
            "val": len(e_val),
            "test": len(e_test),
            "label_distribution": email_parts[i]["label"].value_counts().to_dict(),
        }

        # URL data
        u_train, u_val, u_test = _split_train_val_test(url_parts[i], seed=seed)
        u_train.to_csv(org_dir / "url_train.csv", index=False)
        u_val.to_csv(org_dir / "url_val.csv", index=False)
        u_test.to_csv(org_dir / "url_test.csv", index=False)
        org_meta["url"] = {
            "total": len(url_parts[i]),
            "train": len(u_train),
            "val": len(u_val),
            "test": len(u_test),
            "label_distribution": url_parts[i]["label"].value_counts().to_dict(),
        }

        metadata["organisations"][org_name] = org_meta

    logger.info("Dataset partitioning complete: method=%s, seed=%d", method, seed)
    return metadata
