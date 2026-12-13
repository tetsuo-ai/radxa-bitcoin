"""Estimación anual para Bitcoin en USD, a rendimiento y precio constantes."""

import argparse
import json
import math
from pathlib import Path


def estimate(mhs, watts, tariff, usd_ph_day, btc_ph_day):
    if any(
        not math.isfinite(n) or n < 0
        for n in (mhs, watts, tariff, usd_ph_day, btc_ph_day)
    ):
        raise ValueError("Solo se admiten cantidades finitas no negativas")
    # 1 PH/s = 10**9 MH/s. USD and BTC quotes are rounded independently.
    ph_days = mhs / 1e9 * 365
    gross = usd_ph_day * ph_days
    kwh = watts * 24 * 365 / 1000
    cost = kwh * tariff
    return {
        "gross_usd": gross,
        "gross_sats": btc_ph_day * 1e8 * ph_days,
        "kwh": kwh,
        "power_usd": cost,
        "net_usd": gross - cost,
        "break_even_usd_kwh": gross / kwh if kwh else None,
    }


def measured():
    folder = Path(__file__).resolve().parent
    # Combine the actual searches; don't use the peak of a short test.
    runs = []
    for name in ("replay.json", "replay2.json"):
        if (folder / name).is_file():
            runs.append(json.loads((folder / name).read_text()))
    if not runs:
        raise ValueError(
            "Falta la medición. Indica --mhs o ejecuta replay.py --output replay.json"
        )
    return sum(r["hashes"] for r in runs) / sum(r["seconds"] for r in runs) / 1e6


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--mhs",
        type=float,
        help="velocidad en MH/s, por defecto la de los informes locales",
    )
    p.add_argument("--watts", type=float, default=5.4, help="potencia de ejemplo en W")
    p.add_argument("--usd-kwh", type=float, default=0.20, help="tarifa en USD por kWh")
    p.add_argument(
        "--usd-ph-dia",
        type=float,
        default=20.83,
        help="ingresos brutos en USD por PH/s y día",
    )
    p.add_argument(
        "--btc-ph-dia",
        type=float,
        default=0.000437,
        help="ingresos brutos en BTC por PH/s y día",
    )
    a = p.parse_args()
    try:
        rate = measured() if a.mhs is None else a.mhs
        result = estimate(rate, a.watts, a.usd_kwh, a.usd_ph_dia, a.btc_ph_dia)
    except ValueError as e:
        p.error(str(e))
    print("Escenario de 365 días, 24 h al día, sin comisiones ni mínimos de pago")
    print(f"{rate:.3f} MH/s | {a.watts:g} W supuestos | {a.usd_kwh:g} USD/kWh")
    print(f"{a.usd_ph_dia:g} USD y {a.btc_ph_dia:g} BTC por PH/s al día")
    print(
        f"Bruto esperado {result['gross_sats']:.3f} sat/año o {result['gross_usd']:.7f} USD/año"
    )
    print(
        f"Electricidad {result['kwh']:.3f} kWh/año o {result['power_usd']:.4f} USD/año"
    )
    print(f"Saldo estimado {result['net_usd']:+.6f} USD/año")
    if result["break_even_usd_kwh"] is not None:
        print(f"Tarifa de equilibrio {result['break_even_usd_kwh']:.8f} USD/kWh")
    print(
        "Los valores de referencia son fijos. Usa tus propios datos de consumo, tarifa y rendimiento."
    )


if __name__ == "__main__":
    main()
