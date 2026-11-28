"""Tipografia compartilhada pelo PDF e pelos seus gráficos."""

from pathlib import Path

from matplotlib.font_manager import FontProperties
from matplotlib.text import Text


_DIRETORIO = Path(__file__).resolve().parent / "assets" / "fonts"
FONTE_REGULAR = _DIRETORIO / "OpenSans-Regular.ttf"
FONTE_NEGRITO = _DIRETORIO / "OpenSans-Bold.ttf"


def aplicar_fonte_grafico(figura):
    for texto in figura.findobj(Text):
        arquivo = FONTE_NEGRITO if texto.get_fontweight() == "bold" else FONTE_REGULAR
        texto.set_fontproperties(FontProperties(fname=str(arquivo), size=texto.get_fontsize()))
