<div align="center">

[![Typing SVG](https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=18&duration=2600&pause=900&color=FF003C&center=true&vCenter=true&width=720&lines=detector+estatico+de+packers;ELF+%2B+PE+%2B+TLS+%2B+overlay;sinal+por+sinal%2C+score+explicado)](https://git.io/typing-svg)

![versão](https://img.shields.io/badge/versão-0.4.0-FF003C?style=flat-square)
![linguagem](https://img.shields.io/badge/linguagem-C11-0A0C0E?style=flat-square)
![plataforma](https://img.shields.io/badge/plataforma-Linux-0A0C0E?style=flat-square)
![status](https://img.shields.io/badge/status-em%20desenvolvimento-FFB000?style=flat-square)

</div>

# MalvC

Detector estático, escrito em C11, para identificar sinais de packer e comportamentos suspeitos em binários **ELF** e **PE**.

O MalvC não executa o alvo. Ele mapeia o arquivo em memória, interpreta manualmente os cabeçalhos, mede entropia, procura strings suspeitas, analisa seções, segmentos, imports, TLS e overlay, transformando cada sinal em pontos de um score de 0 a 100.

Nada de caixa-preta: cada ponto vem acompanhado do motivo.

```text
[score] +30 3 seção(ões) com nome de packer conhecido
[score] +20 3 seção(ões) PE suspeita(s)
[score] +10 seção PE RWX
[score] +20 entry point em seção gravável
[score] +15 3 import(s) suspeito(s)
[score] +10 resolução dinâmica de API
[+] Score: 100/100, veredito: provável packer
```

## Status

| Área | Estado |
|---|---|
| ELF: cabeçalho, seções e segmentos | pronto |
| PE: cabeçalho e seções | pronto |
| PE: imports e resolução dinâmica | pronto |
| Score com motivos | pronto |
| PE: TLS callbacks | pronto |
| PE: overlay | pronto |
| Scan de processos via `/proc` | roadmap v0.5 |
| Saída JSON e scan recursivo | roadmap |

- **Versão atual:** `v0.4.0`
- **Última release fechada:** `v0.4.0`

## O que ele detecta

### Comum aos dois formatos

- Identificação do formato pela magic: ELF ou PE/DOS.
- Entropia de Shannon do arquivo inteiro.
- Strings suspeitas ligadas a packers, injeção e resolução dinâmica.
- Score final com veredito: limpo, sinal fraco, suspeito ou provável packer.

### ELF

- Cabeçalho: classe, tipo, máquina, entry point e tabelas de headers.
- Seções com nomes de packers conhecidos.
- Permissões RWX.
- Entropia elevada.
- Tamanho virtual muito maior que o tamanho em arquivo.
- Segmentos suspeitos e possíveis espaços de unpack.
- Entry point em segmento gravável ou fora de segmento executável.
- Binários sem tabela de seções ou com tabela inválida.
- Executáveis com poucos program headers.

### PE

- Cabeçalho: PE32 ou PE32+, máquina, timestamp, entry point RVA e image base.
- Subsistema e data directories.
- Seções com nomes conhecidos como `UPX0`, `UPX1` e `UPX2`.
- Permissões RWX e entropia elevada.
- `vsize` muito maior que `raw_size`.
- Entry point em seção gravável ou fora de seção executável.
- Imports por DLL e função, incluindo import por ordinal.
- APIs suspeitas:
  - `VirtualAlloc`
  - `VirtualProtect`
  - `WriteProcessMemory`
  - `CreateRemoteThread`
  - `LoadLibrary`
  - `GetProcAddress`
- Resolução dinâmica de API.
- Tabela de imports inválida ou ausência de imports.
- Callbacks TLS, que executam antes do entry point.
- Overlay: dado depois da última seção, com tamanho, proporção, entropia e magic embutida.
- Tabela de certificado inválida ou dado depois do certificado.

## Build

Requer Linux, GCC e Make.

Sem dependências externas além da libm.

```bash
git clone https://github.com/HecDY/MalvC.git
cd MalvC
make
```

O build utiliza:

```text
-Wall -Wextra -Wpedantic -std=c11 -O2
```

Warnings são tratados como possíveis bugs até prova em contrário.

## Uso

```bash
./malvc <arquivo>
./malvc --help
```

### Exemplo de análise

```text
[*] MalvC v0.4.0
[+] Alvo: samples/hello_upx.exe
[+] Tamanho: 2048 bytes
[+] Tipo: PE/DOS
[+] Entropia: 4.25
[*] Lendo cabeçalho PE
[+] Classe: PE32+
[+] Máquina: x86_64
[+] Seções: 3
[+] Entry point RVA: 0x5170

[*] Seções PE
    nome         perm RVA        vsize    raw_off    raw_size entropia
    UPX0         rwx  0x1000     16384    0x200      0        n/a [!]
        [!] RWX vsize muito maior que raw_size nome de packer
    UPX1         rwx  0x5000     4096     0x200      1024     5.85 [!]
        [!] RWX nome de packer
    UPX2         rw-  0x6000     4096     0x600      512      1.28 [!]
        [!] nome de packer
[+] Seções analisadas: 3, suspeitas: 3
[!] Seções com nome de packer conhecido: 3
[!] Entry point em seção gravável

[*] Imports PE
    KERNEL32.DLL!LoadLibraryA [!]
    KERNEL32.DLL!ExitProcess
    KERNEL32.DLL!GetProcAddress [!]
    KERNEL32.DLL!VirtualProtect [!]

[+] Imports analisados: 1 DLL(s), 4 função(ões), 3 suspeita(s)
[!] Resolução dinâmica de API (LoadLibrary + GetProcAddress)

[*] Heurísticas
    [score] +30 3 seção(ões) com nome de packer conhecido
    [score] +20 3 seção(ões) PE suspeita(s)
    [score] +10 seção PE RWX
    [score] +20 entry point em seção gravável
    [score] +15 3 import(s) suspeito(s)
    [score] +10 resolução dinâmica de API

[+] Score: 100/100, veredito: provável packer
```

A entropia total do exemplo é apenas 4.25. Isso demonstra por que entropia isolada não é suficiente: a combinação de seções RWX, espaço de unpack, entry point gravável e imports suspeitos fornece sinais adicionais.

## Samples e scores

Os binários de teste não são versionados. O `.gitignore` bloqueia `samples/*`.

Eles são gerados localmente a partir dos arquivos em `tests/`.

| Sample | Tipo | Score | Veredito |
|---|---|---:|---|
| `samples/hello` | ELF limpo | 0 | limpo |
| `samples/hello_upx` | ELF com UPX | 79 | provável packer |
| `samples/hello.exe` | PE limpo | 0 | limpo |
| `samples/hello_tls.exe` | PE com callback TLS | 15 | limpo |
| `samples/hello_overlay_text.exe` | PE com overlay de texto | 10 | limpo |
| `samples/hello_overlay_zip.exe` | PE com ZIP no overlay | 25 | sinal fraco |
| `samples/hello_overlay_mz.exe` | PE com outro PE no overlay | 40 | suspeito |
| `samples/hello_overlay_random.exe` | PE com overlay aleatório grande | 35 | sinal fraco |
| `samples/hello_upx.exe` | PE com UPX | 100 | provável packer |
| `/bin/ls` | ELF do sistema | 10 | limpo |

### Gerando os samples ELF

```bash
gcc -O2 -o samples/hello tests/hello.c

cp samples/hello samples/hello_upx

upx samples/hello_upx
```

### Gerando os samples PE

O sample PE é montado sem CRT, diretamente contra `kernel32`, utilizando Clang, `llvm-dlltool` e `lld-link`.

```bash
cat > /tmp/kernel32.def << 'DEF'
LIBRARY kernel32.dll
EXPORTS
    ExitProcess
    GetStdHandle
    WriteFile
DEF

llvm-dlltool -m i386:x86-64 \
    -d /tmp/kernel32.def \
    -l /tmp/libkernel32.a

clang --target=x86_64-pc-windows-msvc \
    -O2 -c tests/hello_pe.c \
    -o /tmp/hello_pe.o

lld-link /subsystem:console \
    /entry:mainCRTStartup \
    /out:samples/hello.exe \
    /tmp/hello_pe.o \
    /tmp/libkernel32.a

cp samples/hello.exe samples/hello_upx.exe

upx samples/hello_upx.exe

clang --target=x86_64-pc-windows-msvc \
    -O2 -c tests/hello_tls.c \
    -o /tmp/hello_tls.o

lld-link /subsystem:console \
    /entry:mainCRTStartup \
    /include:_tls_used \
    /out:samples/hello_tls.exe \
    /tmp/hello_tls.o \
    /tmp/libkernel32.a

cp samples/hello.exe samples/hello_overlay_text.exe
for i in $(seq 1 8); do
    printf '[config]\nservidor=exemplo.local\nporta=8080\n' \
        >> samples/hello_overlay_text.exe
done

python3 -c "import zipfile; z = zipfile.ZipFile('/tmp/overlay.zip', 'w', zipfile.ZIP_DEFLATED); z.writestr('payload.txt', 'ola do overlay\n' * 64); z.close()"
cat samples/hello.exe /tmp/overlay.zip > samples/hello_overlay_zip.exe
cat samples/hello.exe samples/hello.exe > samples/hello_overlay_mz.exe

cp samples/hello.exe samples/hello_overlay_random.exe
dd if=/dev/urandom bs=4096 count=1 status=none \
    >> samples/hello_overlay_random.exe
```

## Como o score funciona

| Score | Veredito |
|---|---|
| 0–19 | limpo |
| 20–39 | sinal fraco |
| 40–69 | suspeito |
| 70–100 | provável packer |

### Pesos principais

| Sinal | Pontos |
|---|---:|
| Entropia total acima de 7.2 | +25 |
| Entropia total acima de 6.8 | +10 |
| Cabeçalho ELF ou PE inválido | +20 |
| Nome de seção de packer conhecido no PE | +30 |
| Seções suspeitas | +10 cada, teto +20 |
| Segmentos ELF suspeitos | +15 cada, teto +30 |
| Seção ou segmento RWX | +10 |
| Entry point em área gravável | +20 |
| Entry point fora de área executável | +15 |
| Tabela de seções ou imports inválida | +15 |
| Imports suspeitos | +5 cada, teto +15 |
| Resolução dinâmica de API | +10 |
| Nenhum import PE | +10 |
| Import por ordinal | +5 |
| Callback TLS antes do entry point | +15 |
| Callback TLS fora da imagem | +10 |
| Diretório TLS inválido | +15 |
| Overlay presente | +10 |
| Overlay com 25% ou mais do arquivo | +10 |
| Overlay com 50% ou mais do arquivo | +15 |
| Entropia do overlay acima de 7.2 | +10 |
| Magic embutida no overlay | +15 |
| Certificado inválido ou dado depois dele | +10 |
| Strings suspeitas | +2 cada, teto +10 |

O score é heurístico, não uma sentença.

Packers legítimos, instaladores, protetores comerciais e binários muito otimizados podem pontuar alto. Malware bem elaborado também pode pontuar baixo.

O objetivo do MalvC é mostrar **quais sinais foram encontrados**, permitindo que a decisão final seja tomada por quem analisa.

## Arquitetura

```text
MalvC/
├── include/
│   └── malvc.h        tipos, resultados e protótipos
├── src/
│   ├── main.c         CLI e orquestração da análise
│   ├── loader.c       mmap e detecção pela magic
│   ├── entropy.c      entropia de Shannon
│   ├── strings.c      scanner de strings suspeitas
│   ├── elf.c          cabeçalho, seções e segmentos ELF
│   ├── pe.c           cabeçalho, seções, imports, TLS e overlay PE
│   ├── heuristics.c   score, pesos e veredito
│   ├── proc.c         reservado: scan de processos
│   └── report.c       reservado: relatórios e JSON
├── samples/           binários gerados localmente
└── tests/
    ├── hello.c        fonte do sample ELF
    ├── hello_pe.c     fonte do sample PE sem CRT
    └── hello_tls.c    fonte do sample PE com callback TLS
```

Cada parser valida os limites antes de ler:

- Offset e tamanho de tabelas.
- Conversão de RVA para offset de arquivo.
- Strings sem terminador.
- Limites de itens analisados.
- Integridade das estruturas.

Um arquivo hostil não deve conseguir provocar leitura fora do mapa de memória ou processamento infinito.

## Roadmap

### v0.4 — PE Deep Analysis

- [x] TLS callbacks.
- [x] Análise de overlay.
- [x] Melhorias na análise estrutural PE.

### v0.5 — Process Inspection

- [ ] Scan de processos via `/proc`.
- [ ] Identificação de regiões de memória RWX.
- [ ] Indicadores de possível injeção em processos vivos.

### Futuro

- [ ] Saída JSON.
- [ ] Scan recursivo de diretórios.
- [ ] Relatórios estruturados através de `report.c`.

## Aviso

Projeto de estudo em análise estática e formatos de executáveis.

O MalvC não é um antivírus, não substitui uma sandbox e não executa os arquivos analisados.

Analise somente arquivos próprios ou amostras em ambientes isolados.

---

<div align="center">

**MalvC // Static Analysis Toolkit**

`C11` · `ELF` · `PE` · `Linux`

*Signal by signal. No black boxes.*

</div>
