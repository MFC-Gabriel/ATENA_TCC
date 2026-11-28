"""Barras por IP para PDF, com a mesma projeção e cores da interface."""

from io import BytesIO
from threading import RLock
from report_fonts import aplicar_fonte_grafico
from result_sections import configuracao_grafico

_LOCK = RLock()


def grafico_ip_png(linhas, modo="cves"):
    config = configuracao_grafico(modo)
    from matplotlib.figure import Figure
    from matplotlib.backends.backend_agg import FigureCanvasAgg

    with _LOCK:
        fig = Figure(figsize=(9, max(1.65, 0.36 * len(linhas) + 1.5)), dpi=160)
        FigureCanvasAgg(fig)
        ax = fig.add_subplot(111)
        esquerda = [0] * len(linhas)
        ys = list(range(len(linhas)))
        series = []
        for s in config["chaves"]:
            vals = [r["contagens"][s] for r in linhas]
            if not any(vals):
                continue
            ax.barh(
                ys,
                vals,
                left=esquerda,
                color=config["cores"][s],
                height=0.55,
                label=config["rotulos"][s],
            )
            esquerda = [a + b for a, b in zip(esquerda, vals)]
            series.append(s)
        maior = max(esquerda, default=0)
        limite = max(1, maior) * 1.16
        for y, r in zip(ys, linhas):
            ax.text(
                r["total"] + limite * 0.015,
                y,
                r.get("valor_exibido", str(r["total"])),
                va="center",
                fontsize=10,
            )
        ax.set_yticks(ys, [r["ip"] for r in linhas], fontsize=10)
        ax.set_ylim(-0.55, len(linhas) - 0.45)
        ax.invert_yaxis()
        ax.set_xlim(0, limite)
        from matplotlib.ticker import MaxNLocator

        ax.xaxis.set_major_locator(MaxNLocator(integer=True, nbins=5))
        ax.set_xlabel(config["eixo"], fontsize=9.5)
        ax.tick_params(axis="both", length=0, colors="#415567")
        ax.grid(axis="x", color="#D8E2E8", linewidth=0.7)
        ax.set_axisbelow(True)
        for spine in ax.spines.values():
            spine.set_visible(False)
        if len(series) > 1 or (series and modo != "portas"):
            ax.legend(ncol=6, fontsize=8, frameon=False, loc="lower left", bbox_to_anchor=(0, 1.02))
        aplicar_fonte_grafico(fig)
        fig.tight_layout(pad=1.4)
        data = BytesIO()
        fig.savefig(data, format="png")
        data.seek(0)
        return data
