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
import http.cookiejar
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
# Implementação manual de consulta DNS (tipo MX) usando apenas socket,
# sem bibliotecas externas como dnspython.

def _montar_consulta_dns(dominio, tipo=15):
    """Monta um pacote de consulta DNS cru (tipo 15 = MX)."""
    transaction_id = random.randint(0, 65535)
    header = struct.pack(">HHHHHH", transaction_id, 0x0100, 1, 0, 0, 0)

    partes = dominio.split(".")
    question = b""
    for parte in partes:
        question += struct.pack("B", len(parte)) + parte.encode()
    question += b"\x00"
    question += struct.pack(">HH", tipo, 1)  # tipo + classe IN

    return header + question, transaction_id


def _consultar_dns(dominio, tipo=15, servidor="8.8.8.8", timeout=3):
    """Envia a consulta DNS para um servidor público e retorna a resposta crua."""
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
    """Verifica, pelo cabeçalho DNS, se a resposta trouxe algum registro."""
    if not resposta_dns or len(resposta_dns) < 12:
        return False
    ancount = struct.unpack(">H", resposta_dns[6:8])[0]
    return ancount > 0


SERVIDORES_DNS = ["8.8.8.8", "1.1.1.1"]


def validar_dominio(email, timeout=5):
    """
    Verifica se o domínio do e-mail existe e está apto a receber e-mails.
    Tenta registro MX primeiro; se não achar, tenta registro A (fallback).
    Retorna (bool, motivo).
    """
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

    # Fallback: tenta resolver A (domínio existe mesmo sem MX dedicado)
    try:
        socket.getaddrinfo(dominio, None)
        return True, "domínio existe (sem MX, mas resolve)"
    except socket.gaierror:
        return False, "domínio não existe ou não resolve"


# ---------- ETAPA 3: BUSCA EM SITES (ESTILO HOLEHE) ----------
# Consultas feitas só com urllib (stdlib), sem requests.
# Cada função tenta uma vez; se o site cair ou mudar o endpoint,
# ela avisa "indisponível" em vez de quebrar o programa todo.

HEADERS_PADRAO = {"User-Agent": "Mozilla/5.0 (CyberVigiaLite)"}


def _get_json(url, timeout=6):
    req = urllib.request.Request(url, headers=HEADERS_PADRAO)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


def checar_gravatar(email):
    """Gravatar: se existe avatar cadastrado para o hash do e-mail."""
    hash_email = hashlib.md5(email.strip().lower().encode()).hexdigest()
    url = f"https://www.gravatar.com/avatar/{hash_email}?d=404"
    req = urllib.request.Request(url, headers=HEADERS_PADRAO)
    try:
        urllib.request.urlopen(req, timeout=6)
        return True  # 200 = tem avatar cadastrado
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return False  # sem avatar = provavelmente sem conta Gravatar
        return None  # erro diferente, inconclusivo
    except Exception:
        return None


def checar_github(email):
    """GitHub: busca pública de usuários por e-mail."""
    url = f"https://api.github.com/search/users?q={urllib.parse.quote(email)}+in:email"
    try:
        dados = _get_json(url)
        return dados.get("total_count", 0) > 0
    except Exception:
        return None


def checar_duolingo(email):
    """Duolingo: endpoint público retorna usuário se o e-mail já tem conta."""
    url = f"https://www.duolingo.com/2017-06-30/users?email={urllib.parse.quote(email)}"
    try:
        dados = _get_json(url)
        return len(dados.get("users", [])) > 0
    except Exception:
        return None


def checar_firefox(email):
    """Firefox Accounts (Mozilla): endpoint público (POST) informa se o e-mail já tem conta."""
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
    """Pinterest: endpoint público de verificação de e-mail no cadastro."""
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
        # Quando o e-mail já existe, o Pinterest retorna "data": true
        return bool(dados.get("resource_response", {}).get("data", False))
    except Exception:
        return None


TWITTER_BEARER = (
    "AAAAAAAAAAAAAAAAAAAAANRILgAAAAAAnNwIzUejRCOuH5E6I8xnZz4puTs="
    "1Zv7ttfk8LF81IUq16cHjhLTvJu4FA33AGWWjCpTnA"
)


def _twitter_guest_token():
    """Pede um token de visitante público (necessário pra consultar a API sem login)."""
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
    """X (Twitter): verifica se o e-mail já está em uso num cadastro."""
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
        # "valid": False (com mensagem de "taken") indica e-mail já cadastrado
        if dados.get("valid") is False:
            return True
        return False
    except Exception:
        return None


def checar_microsoft(email):
    """Microsoft (Bing, Outlook, Hotmail): a conta Microsoft é a mesma usada pelo Bing.
    IfExistsResult: 0 = conta existe, 1 = não existe. Qualquer outro valor é inconclusivo."""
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
        if resultado in (0, 5, 6):
            return True
        if resultado == 1:
            return False
        return None
    except Exception:
        return None


def checar_apple(email):
    """Apple (iPhone, iCloud, Apple TV): consulta a conta Apple ID no login da Apple.
    Resposta com 'primaryAuthOptions' = conta existe. Baseado no user-scanner."""
    url = "https://idmsa.apple.com/appleauth/auth/federate?isRememberMeEnabled=false"
    corpo = json.dumps({"accountName": email, "rememberMe": False}).encode()
    headers = {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36",
        "Accept": "application/json, text/javascript, */*; q=0.01",
        "Content-Type": "application/json",
        "X-Apple-Domain-Id": "2",
        "X-Apple-Locale": "en_us",
        "X-Apple-Auth-Context": "tv",
        "X-Requested-With": "XMLHttpRequest",
        "Origin": "https://idmsa.apple.com",
        "Referer": "https://idmsa.apple.com/",
    }
    req = urllib.request.Request(url, data=corpo, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            dados = json.loads(resp.read().decode())
        if not isinstance(dados, dict):
            return None
        return "primaryAuthOptions" in dados
    except Exception:
        return None


def checar_dropbox(email):
    """Dropbox: pega o token CSRF (cookie 't') na página e consulta a API.
    Conta como encontrado se o e-mail for o principal ou o de recuperação. Baseado no user-scanner."""
    base = "https://www.dropbox.com"
    headers = {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:150.0) Gecko/20100101 Firefox/150.0",
        "Referer": base,
        "Origin": base,
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    try:
        # 1. Pega o token CSRF, que o Dropbox entrega no cookie "t"
        with opener.open(urllib.request.Request(base, headers=headers), timeout=10) as resp:
            resp.read()
        token = next((c.value for c in jar if c.name == "t"), None)
        if not token:
            return None

        # 2. Consulta a API com o token
        headers_api = dict(headers)
        headers_api["X-CSRF-Token"] = token
        corpo = json.dumps({"email": email}).encode()
        req = urllib.request.Request(
            base + "/2/account/check_user_with_email_exists",
            data=corpo, headers=headers_api, method="POST",
        )
        with opener.open(req, timeout=10) as resp:
            dados = json.loads(resp.read().decode())

        existe = dados.get("exists")
        recuperacao = dados.get("exists_as_recovery_email")
        if not isinstance(existe, bool) or not isinstance(recuperacao, bool):
            return None  # formato mudou: melhor "indisponível" do que resultado errado
        return existe or recuperacao
    except Exception:
        return None


def buscar_em_sites(email):
    """Roda todas as checagens de sites e retorna um dicionário com os resultados."""
    return {
        "Gravatar": checar_gravatar(email),
        "GitHub": checar_github(email),
        "Duolingo": checar_duolingo(email),
        "Firefox": checar_firefox(email),
        "Pinterest": checar_pinterest(email),
        "X (Twitter)": checar_twitter(email),
        "Microsoft (Bing/Edge)": checar_microsoft(email),
        "Apple (iPhone)": checar_apple(email),
        "Dropbox": checar_dropbox(email),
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
    """Acrescenta o resultado da verificação ao arquivo de relatórios, com data e hora.
    A pasta 'relatorios' é criada no diretório de onde o script foi executado."""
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
NOMES_SITES = [
    "Gravatar", "GitHub", "Duolingo", "Firefox", "Pinterest", "X (Twitter)",
    "Microsoft (Bing/Edge)", "Apple (iPhone)", "Dropbox",
]


def _valor_csv(valor):
    if valor is True:
        return "ENCONTRADO"
    if valor is False:
        return "NAO_ENCONTRADO"
    return "INDISPONIVEL"


def salvar_csv(email, formato_ok, dominio_ok, resultados):
    """Acrescenta uma linha no CSV (separador ';', que o Excel em português abre direto)."""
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
            arq.write("﻿")  # BOM: faz o Excel reconhecer acentos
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
            texto = _formatar_resultado(valor)
            # A Microsoft pode dizer "não encontrado" para conta pessoal que existe
            if site == "Microsoft (Bing/Edge)" and valor is False:
                texto += " (pode dar falso negativo em conta pessoal)"
            linhas.append(f"    - {site:<22} ... {texto}")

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
    """Verifica vários e-mails de um arquivo .txt (um por linha).
    Linhas vazias e linhas começando com '#' são ignoradas."""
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
