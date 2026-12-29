
"""Feature extraction shared by training and live detection."""

import re
import pandas as pd

MNEMONIC = re.compile(r"%([A-Z0-9_]+)-(\d)-([A-Z0-9_]+)")

FEATURES = [
    "severity",
    "type_frequency",
    "is_down",
    "is_security",
    "seconds_since_previous",
    "events_last_60s",
    "length"
]

SECURITY = (
    r"err-?disable|violation|bpdu|psecure|port.?security"
)


def extract(df):
    df = df.copy()

    df["collected_at"] = pd.to_datetime(
        df["collected_at"],
        errors="coerce"
    )

    df = df.sort_values(
        "collected_at",
        kind="stable"
    ).reset_index(drop=True)

    text = df["message"].fillna("").astype(str)

    found = text.map(MNEMONIC.search)

    df["message_type"] = [
        f"{m[1]}-{m[3]}" if m else "UNKNOWN"
        for m in found
    ]

    in_text = pd.Series(
        [float(m[2]) if m else None for m in found],
        index=df.index,
        dtype="float"
    )

    # Extract Cisco severity from the Syslog mnemonic.
    # Fall back to the original priority field.
    df["severity"] = (
        in_text.fillna(
            pd.to_numeric(
                df["severity"],
                errors="coerce"
            ) % 8
        ).fillna(-1)
    )

    df["is_down"] = text.str.contains(
        r"\bdown\b",
        case=False,
        regex=True
    ).astype(int)

    df["is_security"] = text.str.contains(
        SECURITY,
        case=False,
        regex=True
    ).astype(int)

    df["length"] = text.str.len()

    df["seconds_since_previous"] = 3600.0
    df["events_last_60s"] = 1

    for _, g in df.groupby(
        ["session", "source_ip"],
        dropna=False
    ):

        gap = g["collected_at"].diff().dt.total_seconds()

        df.loc[g.index, "seconds_since_previous"] = (
            gap.fillna(3600).clip(0, 3600)
        )

        times = g["collected_at"]

        df.loc[g.index, "events_last_60s"] = [
            int(
                (
                    (times <= t) &
                    (times > t - pd.Timedelta(seconds=60))
                ).sum()
            )
            for t in times
        ]

    return df


def matrix(df, type_freq):

    df = df.assign(
        type_frequency=df["message_type"].map(
            type_freq
        ).fillna(0.0)
    )

    return df[FEATURES].astype(float)


def baseline(df):
    """
    Security-focused baseline detection.

    Do not flag events based only on Cisco severity.

    Detect explicit security-related events such as:
    - Port-security violations
    - BPDU Guard events
    - Err-disabled interfaces
    - Security violations

    Normal interface UP/DOWN notifications are not
    automatically classified as security incidents.
    """

    return (
        df["is_security"] == 1
    ).astype(int)
