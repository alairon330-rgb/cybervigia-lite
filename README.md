# Cyber Vigia Lite 🦉

<p align="center">
  <img src="assets/cybervigia_lite_logo.svg" width="160" alt="Logo Cyber Vigia Lite">
</p>

Ferramenta de OSINT (código aberto) para verificação de e-mail — feita em **Python puro**, sem nenhuma biblioteca externa. Roda igual em **CMD (Windows)**, **Kali Linux** e **Termux (Android)**.

Projeto da [Cyber Vigia](https://instagram.com/cybervigia).

## O que ela faz

Dado um e-mail, a ferramenta roda 3 verificações:

1. **Validação de formato** — confere se a sintaxe do e-mail é válida.
2. **Validação de domínio (MX)** — consulta DNS (feita manualmente via `socket`, sem `dnspython`) nos servidores 8.8.8.8 e 1.1.1.1, pra conferir se o domínio existe e recebe e-mails.
3. **Busca em sites** — verifica se o e-mail está cadastrado em alguns serviços públicos:
   - Gravatar
   - GitHub
   - Duolingo
   - Firefox Accounts
   - Pinterest (pode aparecer como "indisponível")
   - X (Twitter)
   - Microsoft (Bing / Outlook / Hotmail / Edge) — pode dar falso negativo em contas pessoais
   - Apple (iPhone / iCloud)
   - Dropbox

Além disso, cada verificação é salva em arquivo na pasta `relatorios/`.

## Requisitos

- Python 3.8 ou superior
- Nenhuma instalação adicional (`pip install`) necessária — usa só a biblioteca padrão do Python

## Como usar

Clone o repositório:

```bash
git clone https://github.com/alairon330-rgb/cybervigia-lite.git
cd cybervigia-lite
```

### Verificar um e-mail

```bash
python cybervigia_lite_email.py exemplo@gmail.com
```

Ou rode sem argumento e digite o e-mail quando for pedido:

```bash
python cybervigia_lite_email.py
```

### Verificar vários e-mails (modo lote)

Crie um arquivo `.txt` com um e-mail por linha. Linhas vazias e linhas começando com `#` são ignoradas:

```
# lista.txt
exemplo@gmail.com
outro@hotmail.com
```

Depois rode:

```bash
python cybervigia_lite_email.py --lote lista.txt
```

Entre um e-mail e outro há uma pausa de 2 segundos, pra não ser bloqueado pelos sites.

### Exportar resultados em CSV

Adicione `--csv` a qualquer comando. Cada verificação vira uma linha na planilha:

```bash
python cybervigia_lite_email.py --csv exemplo@gmail.com
python cybervigia_lite_email.py --csv --lote lista.txt
```

O arquivo fica em `relatorios/resultados_cybervigia_lite.csv`. Ele usa `;` como separador, pra abrir direto no Excel em português.

> **Atenção:** se as colunas de sites mudarem (ex.: ao adicionar um site novo), o cabeçalho do CSV muda também. Antes de rodar de novo, mova o CSV antigo pra outro nome (ex.: `mv relatorios/resultados_cybervigia_lite.csv relatorios/resultados_antigo.csv`), senão as linhas novas ficam sem cabeçalho correspondente.

### Onde ficam os arquivos

| Arquivo | Conteúdo |
|---|---|
| `relatorios/relatorio_cybervigia_lite.txt` | Relatório completo de cada verificação, com data e hora |
| `relatorios/resultados_cybervigia_lite.csv` | Uma linha por e-mail, só com os resultados (só existe se usar `--csv`) |

## Exemplo de saída

```
[ Cyber Vigia Lite ] Verificando: exemplo@gmail.com
--------------------------------------------------
[1] Formato válido ........ SIM
[2] Domínio válido ........ SIM (domínio possui registro MX (DNS 8.8.8.8))
[3] Busca em sites:
    - Gravatar               ... não encontrado
    - GitHub                 ... não encontrado
    - Duolingo               ... não encontrado
    - Firefox                ... não encontrado
    - Pinterest              ... indisponível (não deu pra checar agora)
    - X (Twitter)            ... não encontrado
    - Microsoft (Bing/Edge)  ... não encontrado
    - Apple (iPhone)         ... não encontrado
    - Dropbox                ... não encontrado

Relatório salvo em: relatorios/relatorio_cybervigia_lite.txt
```

## Aviso de uso ético

Esta ferramenta foi feita para fins educacionais e de investigação OSINT ética (verificação da própria exposição digital, pesquisa de segurança, etc.). Use com responsabilidade e sempre dentro da lei. Não use para investigar pessoas sem autorização.

## Contribua

Pull requests são bem-vindos! Ideias de melhorias:
- Adicionar mais serviços na busca
- Melhorar a performance com checagens em paralelo
- Opção de escolher quais sites checar (ex.: `--sites github,firefox`)

---

Feito com 🦉 por **Cyber Vigia**
