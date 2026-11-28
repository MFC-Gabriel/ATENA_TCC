"""Execução cancelável de tarefas bloqueantes e comandos somente de leitura."""
import importlib
import multiprocessing as mp
import os
import signal
import subprocess
import time


class ScanCancelled(Exception):
    pass


def check_cancel(cancel_event=None):
    if cancel_event is not None and cancel_event.is_set():
        raise ScanCancelled('Análise cancelada pelo usuário.')


def _worker(connection, module, function, args, kwargs):
    if os.name != 'nt':
        os.setsid()
    try:
        result = getattr(importlib.import_module(module), function)(*args, **kwargs)
        connection.send(('ok', result))
    except Exception as exc:
        connection.send(('error', f'{type(exc).__name__}: {exc}'))
    finally:
        connection.close()


def _stop_tree(process):
    if not process.is_alive():
        return
    if os.name == 'nt':
        try:
            subprocess.run(['taskkill', '/PID', str(process.pid), '/T', '/F'],
                           capture_output=True, timeout=5,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        except (OSError, subprocess.TimeoutExpired):
            process.kill()
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except PermissionError:
            process.kill()
    process.join(2)
    if process.is_alive():
        process.kill()
        process.join()


def run_job(module, function, args=(), kwargs=None, cancel_event=None, timeout=60):
    """Isola Nmap/NVD em processo encerrável, inclusive subprocessos do Nmap."""
    check_cancel(cancel_event)
    context = mp.get_context('spawn')
    receive, send = context.Pipe(duplex=False)
    process = context.Process(target=_worker,
                              args=(send, module, function, args, kwargs or {}))
    process.start()
    send.close()
    deadline = time.monotonic() + timeout
    try:
        while True:
            check_cancel(cancel_event)
            if receive.poll(0.1):
                try:
                    status, data = receive.recv()
                except EOFError as exc:
                    raise RuntimeError('Processo de coleta terminou sem resposta.') from exc
                if status != 'ok':
                    raise RuntimeError(data)
                return data
            if time.monotonic() >= deadline:
                raise TimeoutError(f'Tempo limite de {timeout}s excedido na coleta.')
            if not process.is_alive():
                if receive.poll(0):
                    continue
                raise RuntimeError('Processo de coleta terminou sem resposta.')
    finally:
        _stop_tree(process)
        process.join()
        receive.close()
        process.close()


def run_command(cmd, timeout=10, encoding='utf-8', cancel_event=None, allowed_codes=(0,)):
    check_cancel(cancel_event)
    flags = subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0
    process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               creationflags=flags)
    deadline = time.monotonic() + timeout
    try:
        while True:
            check_cancel(cancel_event)
            try:
                stdout, stderr = process.communicate(timeout=0.1)
                break
            except subprocess.TimeoutExpired:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f'Tempo limite de {timeout}s excedido para {cmd[0]}.')
        if process.returncode not in allowed_codes:
            message = stderr.decode(encoding, errors='replace').strip()
            raise RuntimeError(f'{cmd[0]} retornou {process.returncode}: {message[:300]}')
        return stdout.decode(encoding, errors='replace')
    finally:
        if process.poll() is None:
            process.kill()
        process.communicate()
