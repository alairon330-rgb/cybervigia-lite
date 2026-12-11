#!/usr/bin/env python3
"""
Cyber Vigia Lite - Verificador de E-mail (OSINT)
Python puro - sem dependências externas (roda em CMD, Kali Linux e Termux)

Autor: Cyber Vigia
"""

import re
import socket
import struct
import random
import sys
import hashlib
import json
import urllib.request
import urllib.parse
import urllib.error
import os
import csv
import datetime
import time


# ---------- ETAPA 1: VALIDAÇÃO DE FORMATO ----------

EMAIL_REGEX = re.compile(
    r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+"
    r"@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$"
)


def validar_formato(email):
    """Verifica se o e-mail tem uma sintaxe válida."""
    return bool(EMAIL_REGEX.match(email))


# ---------- ETAPA 2: VALIDAÇÃO DE DOMÍNIO (MX) ----------

def _montar_consulta_dns(dominio, tipo=15):
    transaction_id = random.randint(0, 65535)
    header = struct.pack(">HHHHHH", transaction_id, 0x0100, 1, 0, 0, 0)

    partes = dominio.split(".")
    question = b""
    for parte in partes:
        question += struct.pack("B", len(parte)) + parte.encode()
    question += b"\x00"
    question += struct.pack(">HH", tipo, 1)

    return header + question, transaction_id


def _consultar_dns(dominio, tipo=15, servidor="8.8.8.8", timeout=3):
    pacote, _ = _montar_consulta_dns(dominio, tipo)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(pacote, (servidor, 53))
        resposta, _ = sock.recvfrom(512)
        return resposta
    except socket.timeout:
        return None
    finally:
        sock.close()


def _tem_respostas(resposta_dns):
    if not resposta_dns or len(resposta_dns) < 12:
        return False
    ancount = struct.unpack(">H", resposta_dns[6:8])[0]
    return ancount > 0


SERVIDORES_DNS = ["8.8.8.8", "1.1.1.1"]


def validar_dominio(email, timeout=5):
    try:
        dominio = email.split("@", 1)[1]
    except IndexError:
        return False, "e-mail sem domínio"

    # Tenta MX em mais de um servidor; repete só se der timeout (sem resposta)
    for servidor in SERVIDORES_DNS:
        for _ in range(2):
            resposta = _consultar_dns(dominio, tipo=15, servidor=servidor, timeout=timeout)
            if resposta is not None:
                if _tem_respostas(resposta):
                    return True, f"domínio possui registro MX (DNS {servidor})"
                break

    try:
        socket.getaddrinfo(dominio, None)
        return True, "domínio existe (sem MX, mas resolve)"
    except socket.gaierror:
        return False, "domínio não existe ou não resolve"


# ---------- ETAPA 3: BUSCA EM SITES (ESTILO HOLEHE) ----------

HEADERS_PADRAO = {"User-Agent": "Mozilla/5.0 (CyberVigiaLite)"}


def _get_json(url, timeout=6):
    req = urllib.request.Request(url, headers=HEADERS_PADRAO)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


def checar_gravatar(email):
    hash_email = hashlib.md5(email.strip().lower().encode()).hexdigest()
    url = f"https://www.gravatar.com/avatar/{hash_email}?d=404"
    req = urllib.request.Request(url, headers=HEADERS_PADRAO)
    try:
        urllib.request.urlopen(req, timeout=6)
        return True
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return False
        return None
    except Exception:
        return None


def checar_github(email):
    url = f"https://api.github.com/search/users?q={urllib.parse.quote(email)}+in:email"
    try:
        dados = _get_json(url)
        return dados.get("total_count", 0) > 0
    except Exception:
        return None


def checar_duolingo(email):
    url = f"https://www.duolingo.com/2017-06-30/users?email={urllib.parse.quote(email)}"
    try:
        dados = _get_json(url)
        return len(dados.get("users", [])) > 0
    except Exception:
        return None


def checar_firefox(email):
    url = "https://api.accounts.firefox.com/v1/account/status"
    corpo = json.dumps({"email": email}).encode()
    headers = {
        "User-Agent": "Mozilla/5.0 (CyberVigiaLite)",
        "Accept": "*/*",
        "Content-Type": "application/json",
        "Referer": "https://accounts.firefox.com/",
        "Origin": "https://accounts.firefox.com",
    }
    req = urllib.request.Request(url, data=corpo, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            dados = json.loads(resp.read().decode())
        return bool(dados.get("exists", False))
    except Exception:
        return None


def checar_pinterest(email):
    payload = json.dumps({"options": {"email": email}, "context": {}})
    url = (
        "https://www.pinterest.com/resource/EmailExistsResource/get/"
        f"?source_url=%2F&data={urllib.parse.quote(payload)}"
    )
    headers = dict(HEADERS_PADRAO)
    headers["X-Pinterest-AppState"] = "active"
    headers["Accept"] = "application/json"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            dados = json.loads(resp.read().decode())
        return bool(dados.get("resource_response", {}).get("data", False))
    except Exception:
        return None


TWITTER_BEARER = (
    "AAAAAAAAAAAAAAAAAAAAANRILgAAAAAAnNwIzUejRCOuH5E6I8xnZz4puTs="
    "1Zv7ttfk8LF81IUq16cHjhLTvJu4FA33AGWWjCpTnA"
)


def _twitter_guest_token():
    url = "https://api.twitter.com/1.1/guest/activate.json"
    headers = {
        "User-Agent": "Mozilla/5.0 (CyberVigiaLite)",
        "Authorization": f"Bearer {TWITTER_BEARER}",
    }
    req = urllib.request.Request(url, data=b"", headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=6) as resp:
        dados = json.loads(resp.read().decode())
    return dados["guest_token"]


def checar_twitter(email):
    try:
        guest_token = _twitter_guest_token()
        url = f"https://api.twitter.com/i/users/email_available.json?email={urllib.parse.quote(email)}"
        headers = {
            "User-Agent": "Mozilla/5.0 (CyberVigiaLite)",
            "Authorization": f"Bearer {TWITTER_BEARER}",
            "x-guest-token": guest_token,
        }
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=6) as resp:
            dados = json.loads(resp.read().decode())
        if dados.get("valid") is False:
            return True
        return False
    except Exception:
        return None


def checar_microsoft(email):
    url = "https://login.microsoftonline.com/common/GetCredentialType"
    corpo = json.dumps({"Username": email}).encode()
    headers = {
        "User-Agent": "Mozilla/5.0 (CyberVigiaLite)",
        "Content-Type": "application/json; charset=utf-8",
        "Accept": "application/json",
    }
    req = urllib.request.Request(url, data=corpo, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            dados = json.loads(resp.read().decode())
        resultado = dados.get("IfExistsResult")
        if resultado == 0:
            return True
        if resultado == 1:
            return False
        return None
    except Exception:
        return None


def buscar_em_sites(email):
    return {
        "Gravatar": checar_gravatar(email),
        "GitHub": checar_github(email),
        "Duolingo": checar_duolingo(email),
        "Firefox": checar_firefox(email),
        "Pinterest": checar_pinterest(email),
        "X (Twitter)": checar_twitter(email),
        "Microsoft (Bing)": checar_microsoft(email),
    }


def _formatar_resultado(valor):
    if valor is True:
        return "ENCONTRADO"
    if valor is False:
        return "não encontrado"
    return "indisponível (não deu pra checar agora)"


# ---------- RELATÓRIO ----------

PASTA_RELATORIOS = "relatorios"
ARQUIVO_RELATORIO = "relatorio_cybervigia_lite.txt"


def salvar_relatorio(linhas):
    os.makedirs(PASTA_RELATORIOS, exist_ok=True)
    caminho = os.path.join(PASTA_RELATORIOS, ARQUIVO_RELATORIO)
    agora = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(caminho, "a", encoding="utf-8") as arq:
        arq.write(f"=== {agora} ===\n")
        for linha in linhas:
            arq.write(linha + "\n")
        arq.write("\n")
    return caminho


ARQUIVO_CSV = "resultados_cybervigia_lite.csv"
NOMES_SITES = ["Gravatar", "GitHub", "Duolingo", "Firefox", "Pinterest", "X (Twitter)", "Microsoft (Bing)"]


def _valor_csv(valor):
    if valor is True:
        return "ENCONTRADO"
    if valor is False:
        return "NAO_ENCONTRADO"
    return "INDISPONIVEL"


def salvar_csv(email, formato_ok, dominio_ok, resultados):
    os.makedirs(PASTA_RELATORIOS, exist_ok=True)
    caminho = os.path.join(PASTA_RELATORIOS, ARQUIVO_CSV)
    novo = not os.path.exists(caminho)
    agora = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    col_dominio = "" if dominio_ok is None else ("SIM" if dominio_ok else "NAO")
    if resultados is None:
        cols_sites = [""] * len(NOMES_SITES)
    else:
        cols_sites = [_valor_csv(resultados[s]) for s in NOMES_SITES]

    linha = [agora, email, "SIM" if formato_ok else "NAO", col_dominio] + cols_sites

    with open(caminho, "a", newline="", encoding="utf-8") as arq:
        escritor = csv.writer(arq, delimiter=";")
        if novo:
            arq.write("\ufeff")
            escritor.writerow(["data_hora", "email", "formato_valido", "dominio_valido"] + NOMES_SITES)
        escritor.writerow(linha)
    return caminho


def verificar_email(email, csv_ativo=False):
    linhas = [f"[ Cyber Vigia Lite ] Verificando: {email}", "-" * 50]

    formato_ok = validar_formato(email)
    linhas.append(f"[1] Formato válido ........ {'SIM' if formato_ok else 'NÃO'}")

    dominio_ok = None
    resultados = None

    if not formato_ok:
        linhas.append("-> E-mail com sintaxe inválida, abortando verificação.")
    else:
        dominio_ok, motivo = validar_dominio(email)
        status = "SIM" if dominio_ok else "NÃO"
        linhas.append(f"[2] Domínio válido ........ {status} ({motivo})")

        linhas.append("[3] Busca em sites:")
        resultados = buscar_em_sites(email)
        for site, valor in resultados.items():
            linhas.append(f"    - {site:<18} ... {_formatar_resultado(valor)}")

    print()
    for linha in linhas:
        print(linha)

    caminho = salvar_relatorio(linhas)
    print(f"\nRelatório salvo em: {caminho}")

    if csv_ativo:
        caminho_csv = salvar_csv(email, formato_ok, dominio_ok, resultados)
        print(f"CSV atualizado em: {caminho_csv}")
    print()


PAUSA_ENTRE_EMAILS = 2  # segundos, evita bloqueio dos sites


def verificar_lote(caminho_arquivo, csv_ativo=False):
    try:
        with open(caminho_arquivo, encoding="utf-8") as arq:
            emails = [
                linha.strip()
                for linha in arq
                if linha.strip() and not linha.strip().startswith("#")
            ]
    except FileNotFoundError:
        print(f"Arquivo não encontrado: {caminho_arquivo}")
        return

    print(f"\n[ Modo lote ] {len(emails)} e-mail(s) para verificar\n")
    for i, email in enumerate(emails, start=1):
        print(f"--- {i}/{len(emails)} ---")
        verificar_email(email, csv_ativo)
        if i < len(emails):
            time.sleep(PAUSA_ENTRE_EMAILS)


if __name__ == "__main__":
    argumentos = sys.argv[1:]
    csv_ativo = "--csv" in argumentos
    argumentos = [a for a in argumentos if a != "--csv"]

    if len(argumentos) >= 2 and argumentos[0] in ("--lote", "-l"):
        verificar_lote(argumentos[1], csv_ativo)
    elif len(argumentos) >= 1:
        verificar_email(argumentos[0], csv_ativo)
    else:
        alvo = input("Digite o e-mail para verificar: ").strip()
        verificar_email(alvo, csv_ativo)
