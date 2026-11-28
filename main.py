# main.py - Ponto de entrada da Atena
#
# Mantido propositalmente sem imports pesados: os processos de coleta (multiprocessing, "spawn")
# reimportam este arquivo ao iniciar, e carregar PySide6/UI/relatório em cada um deles custava ~0,5 s.

import multiprocessing

if __name__ == "__main__":
    multiprocessing.freeze_support()
    from app import main

    main()
