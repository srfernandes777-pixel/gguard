# GGUARD

<p align="center">
  <img src="gguard/data/gguard-logo.png" width="180" alt="Logo do GGUARD">
</p>

**Antivírus educativo para Windows**, feito em Python e PySide6: guarda 24h em
tempo real, regras que reconhecem truques de golpe, proteção de pendrives,
quarentena e uma aranha-sentinela que muda de cor conforme o estado.

<p align="center">
  <img src="docs/gguard.png" width="460" alt="Janela do GGUARD">
</p>

> **Importante:** o GGUARD é um projeto de estudo. Ele **não substitui** um
> antivírus completo como o Microsoft Defender (que já vem grátis no Windows).
> Use os dois juntos.

## Recursos

- **Guarda 24h:** vigia Downloads, Área de Trabalho e Documentos (ou o
  computador inteiro) e analisa cada arquivo novo ou alterado; verifica o que já
  existia ao ligar; fica na bandeja do relógio e pode iniciar com o Windows.
- **Regras de suspeita:** extensão dupla (`boleto.pdf.exe`), nome invertido,
  programa disfarçado de documento, atalho que roda comandos escondidos, script
  baixado da internet, nomes de pirataria/cheat/ferramenta de ataque, falso
  processo do Windows e programas na pasta Inicializar.
- **Pendrives e HDs externos:** verificação completa ao conectar e vigilância
  enquanto conectados, incluindo o golpe da “pasta trocada por atalho”.
- **Quarentena:** isola (move e embaralha) com confirmação, restaura conferindo
  o SHA-256 e permite marcar alarmes falsos como confiáveis.
- **Verificação completa agendada:** toda semana (ou todo dia) no horário que
  você escolher; se o PC estava desligado, roda quando a guarda ligar.
- **Assinaturas online:** hashes reais de malware do **MalwareBazaar**
  (abuse.ch), atualizados sozinhos a cada 6 h com uma chave grátis, ou
  importados de um arquivo baixado no navegador.
- **Assinaturas SHA-256** locais e, opcionalmente, o motor **ClamAV** instalado.
- **Relatórios JSON**, CLI completa (`python -m gguard --help`) e mais de 260
  testes automatizados.

O GGUARD nunca apaga nada sozinho e nunca executa os arquivos analisados.

## Instalar (sem Python)

Baixe o `GGUARD-Instalador.exe` na página **Releases** do GitHub (ou em
[ggpd.com.br/gguard.html](https://www.ggpd.com.br/gguard.html)) e abra.
Ele instala só para o seu usuário (não pede administrador), cria o atalho no
Menu Iniciar e pode deixar o GGUARD iniciando com o Windows. Como o instalador
não tem assinatura digital paga, o Windows pode mostrar “O Windows protegeu o
computador”: clique em **Mais informações → Executar assim mesmo**.

- **Atualizar:** abra o instalador da versão nova por cima. Ele fecha o GGUARD
  sozinho e mantém configurações, quarentena, histórico e assinaturas.
- **Desinstalar:** Configurações → Aplicativos → GGUARD. Ele fecha tudo, tira os
  arquivos-isca e pergunta se deve apagar também os dados (padrão: manter).
- **Sem instalar:** baixe o `GGUARD-Portatil.zip`, extraia e abra `GGUARD.exe`.
- **Versão nova:** uma vez por dia o GGUARD vê no GitHub se saiu versão nova e
  avisa pela bandeja (ou peça em **Procurar atualizações**, no menu da bandeja).
  Ele só avisa e abre a página oficial: nunca baixa nem instala nada sozinho, e
  não envia nada sobre você. Dá para desligar em **Configurar**.

## Início rápido (código-fonte)

```powershell
git clone https://github.com/srfernandes777-pixel/gguard.git
cd gguard
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m gguard gui
```

Para gerar o aplicativo `.exe` e o instalador, rode `build.bat` (detalhes
abaixo).

## Requisitos

- Python 3.10 ou superior
- PySide6 Essentials (módulos Qt Widgets) e watchdog (monitoramento de pastas),
  instalados automaticamente pelo comando `python -m pip install -e .`

## Gerar o aplicativo para Windows

Resumo: `build.bat` gera em `dist\`:

- `GGUARD\GGUARD.exe` — o aplicativo (pasta inteira);
- `GGUARD-x.y.z-portatil.zip` — a mesma pasta compactada;
- `GGUARD-x.y.z-instalador.exe` — o instalador, **se** o Inno Setup 6 estiver
  instalado (`winget install JRSoftware.InnoSetup`; sem ele, o build avisa e
  gera só o portátil). O script do instalador é `installer\gguard.iss`.

O executável leva nome, versão e descrição nas propriedades do arquivo
(`tools\windows_version_info.py`) e o atalho do instalador usa o mesmo
identificador do aplicativo, então as notificações aparecem como **GGUARD**.

### Publicar uma versão no GitHub

1. Atualize a versão em `gguard\__init__.py` e `pyproject.toml` e escreva a
   seção `## [x.y.z]` no `CHANGELOG.md`.
2. Faça o commit e envie (`git push`).
3. Crie e envie a tag: `git tag v1.0.0` e `git push origin v1.0.0`.

O workflow **Release** (`.github/workflows/release.yml`) confere se a tag bate
com a versão, roda os testes, gera o instalador e o portátil no Windows e
publica o Release com as notas do CHANGELOG. No Release os arquivos têm nome
fixo (`GGUARD-Instalador.exe` e `GGUARD-Portatil.zip`), então o link
`…/releases/latest/download/GGUARD-Instalador.exe` sempre baixa a versão mais nova. Em **Actions → Release → Run
workflow** dá para só gerar os arquivos para baixar, sem publicar.

As versões exatas das bibliotecas ficam em `constraints.txt`. Os testes do
GitHub, o Release e o `build.bat` instalam com elas, então o instalador sai com as
mesmas versões que passaram nos testes. Para atualizar uma biblioteca, troque em
`constraints.txt` e no extra `packaging` do `pyproject.toml` e rode os testes.

### Detalhes do build

Com Python instalado, execute `build.bat` na raiz do projeto. O script prepara
o ambiente `.venv`, instala as dependências de empacotamento e gera
`dist\GGUARD\GGUARD.exe` e os arquivos necessários ao lado. Distribua ou copie
a pasta `dist\GGUARD` inteira; o EXE não é independente. O formato onedir evita
a extração das dependências para `%TEMP%` que ocorre no modo one-file. Os
temporários de build também são direcionados para uma subpasta temporária de
`build`, no mesmo volume do projeto, e removidos ao final. O pacote inclui
somente os arquivos do próprio GGUARD; não inclui o ClamAV nem definições dele.
O build deriva `gguard\data\gguard-icon.ico` da arte com transparência,
incorpora os tamanhos de ícone para Windows no executável e valida o recurso
embutido; o ícone da janela sozinho não substitui esse recurso do Explorer.
O extra de empacotamento fixa PyInstaller 6.22.3 e PySide6 Essentials 6.12.1,
as versões usadas para validar o build Windows deste projeto. O build é
específico para Windows; outros sistemas operacionais não foram validados.

O GGUARD funciona no modo **Assinaturas SHA-256 locais** sem ClamAV. Para usar
o motor ClamAV, cada pessoa que receber o aplicativo precisa instalar o ClamAV
e manter suas próprias definições locais. O GGUARD não copia, baixa nem atualiza
essas definições.

## Executar no Windows

No PowerShell, na pasta do projeto:

```powershell
.\.venv\Scripts\python.exe -m gguard scan "C:\caminho\para\analisar"
```

Também é possível usar o Python ativo no terminal:

```powershell
python -m gguard scan "C:\caminho\para\analisar"
```

## Interface gráfica

Instale o projeto e suas dependências no ambiente Python ativo:

```powershell
python -m pip install -e .
```

Abra a interface compacta, centralizada na tela:

```powershell
python -m gguard gui
```

O cabeçalho e o ícone da janela usam a arte `gguard/data/gguard-logo.png`
(fundo transparente). O ícone do `.exe` usa essa arte de 48 px para cima e a
versão simplificada `gguard-icon-small.png` (close na aranha) em 16–32 px, onde
o emblema completo ficaria ilegível. Se o asset não estiver disponível, a interface mostra o
texto GGUARD como alternativa e informa o caminho esperado.

Também é possível usar `gguard gui` após a instalação. Na janela, use
**Arquivo…** ou **Pasta…** no cartão **Alvo da análise**, que confirma o tipo escolhido e
mostra o nome do item, mantendo o caminho completo em tooltip e acessibilidade.
Cancelar o seletor preserva a escolha anterior. Selecionar um alvo não inicia
a análise: use **Iniciar verificação** quando estiver pronto. O botão ▶ ao lado
dos relatórios faz a **demonstração local**, independente da seleção. A lista de resultados é atualizada
enquanto a análise roda em uma thread separada. A interface
apresenta correspondências, itens não classificados e erros de leitura.
Escolha explicitamente o motor no seletor **Motor**; os botões **Definir…** e
**Automático** e as mensagens do ClamAV só aparecem com ele selecionado.
ClamAV indisponível não faz a interface voltar automaticamente ao SHA-256.
Selecione uma detecção ou erro e use **Investigar selecionado**, ou dê duplo
clique no resultado, para abrir uma explicação em PT-BR com caminho, motor,
assinatura e mensagem técnica original. Erros como `Can't get file status` são
explicados como falha ao obter/ler o estado do item, com causas possíveis
(permissões, item movido/alterado ou bloqueado) e verificações sem presumir a
causa nem recomendar elevação indiscriminada de privilégios. Detecções são
descritas como correspondências de assinatura, não confirmação independente;
as orientações recomendam não abrir/executar e consultar ferramenta confiável
ou suporte de TI. O GGUARD não exclui nem coloca arquivos em quarentena. Itens
não classificados não são tratados como limpos.
Durante a verificação, o botão **Cancelar verificação** interrompe a análise
cooperativamente. Resultados dos arquivos já processados são preservados; a
leitura atual é descartada se ainda estiver incompleta, e o relatório é marcado
como parcial/inconclusivo. Arquivos restantes não são analisados nem tratados
como seguros. O cancelamento é cooperativo: aguarda a operação de leitura em
curso retornar e não interrompe à força uma chamada de sistema travada.

Para ver uma correspondência sem alterar a base oficial, use **Demonstração
local** na GUI ou execute:

```powershell
python -m gguard demo
```

O GGUARD cria um pequeno arquivo de texto benigno e uma assinatura temporária
com o ID `DEMONSTRACAO`, compara ambos pelo scanner normal e remove os arquivos
temporários ao terminar. O resultado é identificado como demonstração e diz
explicitamente que **não é detecção de malware**. Nenhuma amostra ou assinatura
é adicionada à base oficial.

### A aranha-sentinela

A aranha no canto superior direito mostra o estado do GGUARD (passe o mouse
sobre ela para ver a explicação):

| Cor | Significado |
| --- | --- |
| Cinza | parada: nenhuma verificação em andamento |
| Ciano (patas se mexendo) | verificando (manual ou pendrive recém-conectado) |
| Verde | a última verificação terminou sem alertas |
| Laranja | há arquivo suspeito (ou erro de leitura a conferir) |
| Vermelho (pulsando) | há arquivo que corresponde a uma assinatura conhecida |
| Branco (pulsando) | atenção: você selecionou um arquivo com alerta, está isolando algo ou está na quarentena |

Com a guarda 24h ligada, os olhos “respiram” devagar mesmo com a aranha parada.
Alertas da guarda e dos pendrives só aumentam a cor (nunca escondem um alerta
anterior); ao isolar todos os itens com alerta da lista, ela volta ao verde.

## Guarda 24h (proteção em tempo real)

A guarda vigia pastas escolhidas e analisa automaticamente, com a base SHA-256
local, todo arquivo **criado, baixado, alterado, renomeado ou movido** para
dentro delas (inclusive subpastas). Por padrão vigia Downloads, Área de
Trabalho e Documentos.

Na GUI, a linha **GUARDA 24H** mostra se a proteção está ATIVA e o que foi
analisado por último. **Ligar guarda**/**Desligar guarda** alterna a proteção e
a escolha é lembrada na próxima abertura. **Configurar…** abre:

- a lista de pastas vigiadas (adicionar, remover, restaurar padrão);
- **Iniciar com o Windows**: grava `GGUARD --background` em
  `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (somente o usuário
  atual, sem administrador). Ao ligar o PC, o GGUARD abre direto na bandeja, já
  de guarda. Também pode ser desligado pelo Gerenciador de Tarefas;
- os últimos alertas (detecções e erros).

Com a guarda ativa, **fechar a janela não encerra o GGUARD**: ele continua no
ícone da bandeja (perto do relógio). Clique no ícone para abrir; use o botão
direito > **Sair** para encerrar de verdade. Quando um arquivo corresponde a
uma assinatura, aparece uma notificação do Windows e a detecção é gravada em
`%LOCALAPPDATA%\GGUARD\deteccoes.jsonl`.

Detalhes do funcionamento:

- arquivos em download (`.crdownload`, `.part`, `.tmp`…) são ignorados; o nome
  final é analisado quando o navegador termina e renomeia o arquivo;
- a guarda espera o arquivo parar de crescer antes de ler, e tenta de novo se
  outro programa estiver com ele bloqueado;
- um arquivo inalterado não é relido; arquivos acima de 512 MiB são pulados e
  isso aparece nos alertas;
- a guarda só **avisa**: ela não apaga, move nem bloqueia nada sozinha. Isolar
  na quarentena é sempre uma decisão sua. A abertura do arquivo não é impedida;
- a guarda usa o motor SHA-256 local com as regras de suspeita. O ClamAV continua disponível para
  verificações manuais (rodar `clamscan` a cada arquivo seria lento demais).

### Guarda como serviço (funciona com o painel fechado)

A vigilância roda num **processo próprio**, separado da janela. A janela e o
ícone da bandeja são só o **painel**: ligam e desligam a guarda, mostram alertas
e a aranha, mas fechar o painel **não** desliga a proteção.

- **Ligar guarda** inicia o serviço (`GGUARD.exe --service`, ou
  `python -m gguard service` no modo de desenvolvimento) em segundo plano, sem
  janela de console. Se ele já estiver rodando, o painel só se reconecta.
- Na bandeja: **Fechar o painel (a guarda continua)** ou **Desligar a guarda e
  sair**.
- **Batimento:** o serviço grava seu estado a cada 2 s. Se o processo morrer, o
  painel percebe (pela trava de instância única, que o Windows solta sozinho) e
  **reinicia o serviço automaticamente** — até 5 vezes em 10 minutos; depois disso
  deixa a guarda desligada e avisa, para não ficar em ciclo de falhas.
- **Desligamento limpo:** o painel pede ao serviço para parar; ele termina a
  análise em andamento, grava o estado e solta a trava. Só se não responder em
  8 s o processo é encerrado à força.
- **Alerta com o painel fechado:** o serviço abre o painel na bandeja para
  avisar. Alertas que aconteceram com o painel fechado aparecem ao reabrir (um
  aviso só, se forem vários), sem repetir os que você já viu.
- **Instância única:** abrir o GGUARD de novo só traz o painel que já está aberto.

Arquivos em `%LOCALAPPDATA%\GGUARD`: `guarda-estado.json` (batimento),
`guarda-eventos.jsonl` (alertas; gira ao passar de 2 MB), `guarda-servico.log`
(registro técnico do serviço) e as travas `guarda.lock` / `painel.lock`.

### Proteção contra ransomware

Ransomware criptografa seus arquivos e pede resgate. Com a opção **Proteção
contra ransomware** (ligada por padrão em **Configurar…**), a guarda observa
Documentos, Desktop, Imagens, Vídeos, Música, Downloads e OneDrive. Imagens,
Vídeos e Música são observados **só** para isso (o conteúdo não é analisado).

Mexer em muitos arquivos de uma vez, sozinho, **não** gera alerta —
descompactar, sincronizar o OneDrive, trocar de branch no Git ou editar fotos
fazem isso. O alerta exige sinais típicos de criptografia em massa, dentro de
30 segundos:

| Sinal | Exemplo |
| --- | --- |
| 6+ arquivos ganhando uma extensão nova | `contrato.docx` → `contrato.docx.locked` |
| 6+ arquivos de texto virando dados embaralhados | `.txt`, `.csv`, `.json`… com entropia > 7,2 bits/byte |
| Bilhete de resgate (alerta imediato) | `COMO_RECUPERAR_ARQUIVOS.txt`, `_readme.txt` |
| Arquivo-isca alterado, renomeado ou apagado (imediato) | ver abaixo |

Extensões acrescentadas por programas comuns (`.bak`, `.zip`, `.7z`, `.old`,
`.part`…) e as pastas `.git`, `node_modules` e caches não contam. Áudio e
imagens (`.wav`, `.bmp`, `.jpg`…) também não entram na regra do conteúdo
embaralhado: um som sintetizado ou uma foto já são “aleatórios” por natureza.

**Pastas de nuvem (OneDrive, Google Drive, Dropbox):** quando muitos arquivos
mudam de uma vez lá dentro e nenhum outro programa está gravando pesado (só o
próprio OneDrive, ou ninguém), o aviso vira **atenção** (laranja): “provável
sincronização”, com a dica de abrir um dos arquivos para conferir. Se outro
programa estiver gravando muito, continua sendo o alerta vermelho de ransomware.
Bilhete de resgate e arquivo-isca mexido são **sempre** vermelhos, em qualquer
pasta.

Quando dispara, o GGUARD:

1. mede durante 1 segundo **quais processos mais gravam no disco** (o aviso de
   arquivo do Windows não diz quem fez a mudança, então este é o “provável
   culpado”). Quem grava menos de 512 KB/s (cache do navegador, indexação de
   busca do Windows) não entra na lista; se ninguém estiver gravando pesado, o
   alerta diz que a atividade já tinha parado;
2. deixa a aranha **vermelha**, mostra uma notificação e abre a janela
   **Possível ransomware** com os sinais, os arquivos afetados e os processos;
3. oferece **Encerrar processo selecionado…** (sempre com confirmação);
4. registra tudo na auditoria. Novos alertas da mesma pasta esperam 5 minutos
   (iscas e bilhetes de resgate, 5 segundos), para não virar enxurrada.

**Arquivos-isca** (opcional, desligado por padrão): cria em cada pasta
protegida três arquivos escondidos `!gguard-isca…` (nomes que aparecem primeiro
na ordem alfabética, que muitos ransomwares seguem). Nenhum programa legítimo
mexe neles; se o conteúdo mudar, ou se forem renomeados ou apagados, o alerta é
imediato. Sincronização e backup que só tocam os atributos não contam.
Desligar a opção remove as iscas.

Limites honestos: o GGUARD **não bloqueia** a gravação — isso exige um driver de
sistema, como o do Microsoft Defender (ative também a **Proteção contra
ransomware / Acesso controlado a pastas** do Windows). O GGUARD avisa rápido e
ajuda a parar o processo; arquivos já cifrados precisam ser recuperados de
backup ou do histórico de versões do OneDrive.

### Auditoria

`%LOCALAPPDATA%\GGUARD\auditoria.jsonl` registra **o que aconteceu, por quê e
o que foi feito**: cada alerta (com o tipo de motivo — assinatura, regra de
suspeita com o nome das regras, ransomware com os processos medidos — a origem e
o endereço de onde o arquivo foi baixado) e cada ação: isolar, restaurar,
excluir, confiar, encerrar processo, ligar, desligar e reiniciar a guarda,
inclusive as que falharam e por quê. Veja em **Configurar… → Auditoria…** ou com
`python -m gguard audit --limit 50`. O arquivo gira ao passar de 5 MB.

### Programas abertos

Com **Vigiar programas abertos** (ligado por padrão em **Configurar…**), o
GGUARD olha, a cada segundo, os processos que **acabaram de iniciar** e alerta
quando:

| Sinal | Exemplo | Gravidade |
| --- | --- | --- |
| O arquivo do programa é suspeito | `KMSpico Activator.exe`, `boleto.pdf.exe` aberto | a do arquivo |
| PowerShell com comando escondido ou que baixa e executa | `powershell -w hidden -enc …`, `iex (…DownloadString(…))` | alta |
| PowerShell só com comando codificado | `powershell -EncodedCommand …` | média |
| `mshta` rodando script da internet | `mshta http://…` | alta |
| `certutil` baixando/decodificando | `certutil -urlcache -f http://…` | alta |
| `regsvr32` / `rundll32` com script remoto ou DLL de Temp/Downloads | `regsvr32 /i:http://… scrobj.dll` | alta |
| Script `.vbs`/`.js` de Downloads/Desktop/Temp executado | `wscript Downloads\boleto.vbs` | alta |
| Documento abrindo prompt de comando (macro) | Word/Excel/Outlook/PDF → `cmd`/`powershell` | alta |
| Programa rodando da Lixeira | `C:\$Recycle.Bin\…\x.exe` | alta |

Correlações (sinais cruzados):

- **arquivo marcado como suspeito foi aberto**: um arquivo que chegou há até
  15 min e já tinha alerta é executado → alerta alto;
- **programa recém-baixado** que dispara outra regra ganha o contexto “chegou há
  N min”;
- **persistência**: algo novo aparece na pasta Inicializar até 5 min depois de um
  programa de risco (Downloads, Temp, Desktop…) ser aberto → o alerta aponta esse
  programa como provável responsável.

Alertas altos abrem a janela **Programa suspeito** com o comando, quem abriu o
programa e o botão **Encerrar processo selecionado…** (com confirmação). Os
médios ficam no histórico. O mesmo programa só gera um novo alerta a cada 10
minutos. Abrir um programa de Downloads, sozinho, **não** gera alerta — e
processos que já estavam abertos quando a guarda ligou não são reavaliados.
Como no ransomware, o GGUARD **não impede** a execução (isso exige um driver de
sistema); ele avisa em cerca de 1 segundo e ajuda a encerrar.

### Integridade dos dados do GGUARD

A lista de confiáveis e os dados da quarentena são assinados (HMAC-SHA256) com
uma chave aleatória do seu usuário, guardada em `chave-integridade.bin` e
protegida pela DPAPI do Windows (só a sua conta, neste PC, consegue abri-la).

- **Lista de confiáveis editada por fora** → é ignorada por inteiro (nada vira
  confiável) e o problema é avisado.
- **Item da quarentena editado por fora** (por exemplo, trocando o destino da
  restauração para a pasta Inicializar) → a restauração é recusada; excluir
  continua permitido.
- **Chave apagada ou ilegível** → avisado; a chave nunca é trocada sozinha.
- Ao ligar, a guarda confere tudo, mostra um aviso na bandeja e registra os
  problemas na auditoria. Dados das versões anteriores são assinados uma única
  vez (o arquivo `integridade-ativa` marca isso; sem assinatura depois disso =
  adulteração).

Limite honesto: isso pega edição manual, corrupção e ataques genéricos. Um
programa malicioso que rode como o seu usuário **e** seja feito sob medida
contra o GGUARD poderia usar a mesma chave; contra isso só um serviço rodando
como administrador/sistema ajudaria.

### Verificação completa agendada

A guarda analisa o que chega ou muda; a verificação agendada **revisa tudo de
novo** — útil porque as assinaturas online crescem todo dia e um arquivo antigo
pode virar alerta hoje. Configure em **Configurar… → Verificação completa
automática** (padrão: todo domingo às 12h, pastas vigiadas):

- **Toda semana / Todo dia**, o dia e a hora;
- **pastas vigiadas** (tudo dentro delas, mais as pastas Inicializar) ou
  **computador inteiro** (também os tipos de risco de todos os discos, com os
  mesmos filtros da proteção ampla: fora a pasta do Windows e os caches);
- **Verificar agora** roda na hora, em segundo plano — pode fechar a janela.

Se o PC estiver desligado ou dormindo no horário, a verificação roda assim que
a guarda ligar de novo (depois de ~5 min, para não pesar no boot). Em notebook
na bateria ela espera a tomada (até 3 dias). Ligar a agenda pela primeira vez
não dispara nada de surpresa: conta a partir do próximo horário. Graças ao
[cache de hashes](#cache-de-hashes), da segunda vez em diante só relê o que
mudou. Os alertas aparecem como os da guarda (origem “agendada”), o resumo vai
para a bandeja e cada verificação entra na **Auditoria**; uma verificação
interrompida (desligou no meio) conta como não feita e roda de novo depois.

### Cache de hashes

O SHA-256 de cada arquivo analisado fica em `cache-hashes.sqlite3`, junto com o
tamanho e a data de modificação. Se o arquivo não mudou, o hash é reaproveitado
sem reler o conteúdo — a verificação inicial e as verificações manuais de pastas
grandes ficam muito mais rápidas. O cache guarda **só o hash**: a classificação
(assinaturas, regras, confiáveis) é sempre refeita, então uma base nova vale na
hora. Como um programa malicioso poderia trocar o conteúdo mantendo tamanho e
data, cada entrada vale no máximo **7 dias**; depois disso o arquivo é relido.
Se o cache não puder ser usado (disco cheio, pasta bloqueada), a análise segue
normalmente sem ele.

### Verificação ao ligar a guarda

A guarda reage a arquivos novos ou alterados. Para não deixar passar o que **já
estava** no PC, toda vez que ela é ligada (inclusive ao iniciar com o Windows)
faz uma verificação rápida, em segundo plano, das pastas vigiadas e das pastas
**Inicializar** do Windows. Para ser rápida mesmo com pastas grandes, ela olha
só arquivos de risco: programas, scripts, atalhos, DLLs, compactados, imagens de
disco, documentos com macro e qualquer arquivo com nome suspeito. Se encontrar
algo, mostra uma única notificação com o total; se estiver tudo certo, só
atualiza a linha de status.

### Computador inteiro

Em **Configurar…**, a opção **Proteger o computador inteiro** faz a guarda
vigiar também todos os discos fixos (C:\\, D:\\…). Para não deixar o PC lento:

- nas **pastas vigiadas** (Downloads, Desktop, Documentos…) todo arquivo continua
  sendo analisado;
- **no resto do disco**, só tipos que executam código ou costumam carregar vírus:
  programas, scripts, atalhos, DLLs, imagens de disco, compactados e documentos
  (inclusive com macro) — além de qualquer arquivo com nome suspeito;
- ficam de fora a pasta do Windows, a pasta de dados do GGUARD, lixeira, caches
  de navegador e pastas de programação (`.git`, `node_modules`, `.venv`…);
- arquivos do sistema bloqueados para leitura são pulados em silêncio.

Isso cobre lugares onde vírus costumam se esconder: `AppData`, `Temp`,
`ProgramData` e a pasta **Inicializar**. Se uma rajada muito grande de mudanças
acontecer de uma vez (atualização grande, por exemplo), o Windows pode deixar de
avisar alguns eventos; a verificação manual continua disponível para isso.

### Pendrives, cartões e HDs externos

Com a opção **Pendrives e HDs externos** ligada (padrão, em **Configurar…**),
a guarda verifica a cada 2 segundos as unidades conectadas. Quando um pendrive,
cartão de memória ou HD externo novo aparece, o GGUARD:

1. avisa na bandeja que a unidade foi conectada;
2. faz uma **varredura completa** dela em segundo plano (assinaturas + regras
   de suspeita + regras de pendrive);
3. passa a **vigiar a unidade em tempo real** enquanto ela estiver conectada;
4. mostra uma única notificação com o resumo (“nenhum alerta” ou “N alertas”).

Unidades que já estavam conectadas quando a guarda foi ligada passam a ser
vigiadas, mas não recebem varredura completa automática; para isso, selecione
a pasta raiz (ex.: `E:\`) e use **Iniciar verificação**. HDs externos são
reconhecidos quando aparecem depois que a guarda foi ligada (o Windows os
classifica como discos fixos, iguais ao disco interno).

## Regras de suspeita (heurística)

Além das assinaturas, o motor SHA-256 aplica regras que reconhecem **truques
usados para enganar pessoas**, sem precisar conhecer o vírus antes. O resultado
aparece como **SUSPEITO** (amarelo), com o motivo em PT-BR em **Investigar
selecionado**:

| Regra | Exemplo | Gravidade |
| --- | --- | --- |
| Extensão dupla | `boleto.pdf.exe`, `foto.jpg      .scr` | alta |
| Nome invertido | `fatura‮fdp.exe` (caractere que inverte o texto) | alta |
| Programa disfarçado de documento | `contrato.pdf` que começa com `MZ` | alta |
| Atalho que executa comandos | `Fotos.lnk` → `cmd.exe /c start x.vbs` | alta |
| Pasta escondida trocada por atalho | pasta `Trabalhos` oculta + `Trabalhos.lnk` | alta |
| Script raro vindo de fora | `.vbs`, `.hta`, `.scr`, `.wsf`… baixado ou em pendrive | alta |
| Script comum vindo de fora | `.js`, `.ps1`, `.bat`, `.cmd` baixado ou em pendrive | média |
| `autorun.inf` na raiz do pendrive | — | média |
| Nome de pirataria/trapaça/ataque em programa | `GTA V Crack.zip`, `KMSpico Activator.exe`, `h4ck3r.exe`, `FreeRobux.exe` | alta |
| Nome de processo do Windows fora de `C:\Windows` | `svchost_update.exe`, `lsass.exe` em AppData | alta |
| Programa/script na pasta Inicializar | `…\Startup\updater.vbs` | alta (atalho: média) |

O nome só conta em arquivos que **rodam código ou carregam programas**
(executáveis, scripts, atalhos, `.dll`, `.zip`/`.rar`/`.7z`/`.iso`). Uma imagem,
um preset (`.fst`) ou um texto com “crack” no nome não faz nada sozinho, então
não gera alerta. Palavras comuns em áudio e plugins, como “patcher” e “bypass”,
não contam sozinhas; “bypass” só conta junto de um alvo de ataque (“UAC
bypass”, “AMSI bypass”). As palavras da **sua** lista
(`palavras-suspeitas.txt`) valem para qualquer tipo de arquivo.

### Alarme falso: confiar ou ignorar uma pasta

- **Confiar…** (Configurar → últimos alertas): selecione um ou vários alertas
  (Ctrl/Shift) e marque como confiáveis. O SHA-256 vai para a lista de
  confiáveis e o arquivo não alerta mais **enquanto o conteúdo for o mesmo**.
  Se mudar, volta a ser analisado.
- **Pastas ignoradas…** (Configurar): pastas que você conhece, como presets,
  plugins e projetos do FL Studio, deixam de ser analisadas pela guarda, pela
  verificação ao ligar e pela agendada. A proteção contra ransomware continua
  valendo nelas.

- **Pela Auditoria:** clique com o botão direito num alerta para isolar,
  confiar, ignorar a pasta, abrir o local do arquivo ou ver os detalhes. Para
  confiar, o GGUARD confere o arquivo de novo: se ele mudou depois do alerta,
  pede para analisar outra vez antes.

Cada escolha entra na **Auditoria**.

**Termos de segurança (opcional):** nomes com *vírus, malware, ransomware,
spyware, adware, phishing, trojan, worm, miner* aparecem muito mais em
antivírus, relatórios e cursos legítimos do que em vírus de verdade (que não se
apresentam pelo nome). Por isso essa suspeita vem **desligada**; para ser mais
rigoroso, ligue **Também suspeitar de nomes com vírus, malware…** em
**Configurar…** (vale para a guarda e as verificações manuais) ou use
`--palavras-seguranca` no terminal. O alerta deixa claro que pode ser um arquivo
legítimo de segurança.

Nomes suspeitos são comparados por **palavra inteira** (“Receita de
crackers.pdf” não é “crack”), entendendo separadores, camelCase e escrita
disfarçada (`h4ck3r` = `hacker`). Para acrescentar palavras próprias, crie
`%LOCALAPPDATA%\GGUARD\palavras-suspeitas.txt` com uma palavra por linha
(linhas com `#` são comentários).

“Vindo de fora” usa a **marca da Web** que o Windows grava em todo arquivo
baixado pelo navegador (ou extraído de um ZIP baixado); o endereço de origem
aparece no alerta. Na guarda, a notificação imediata aparece para assinaturas
e sinais de gravidade alta; os de gravidade média ficam no histórico, para não
incomodar quem programa. **Suspeito não é confirmação de vírus**: é um aviso
para não abrir antes de conferir. Nos relatórios JSON, esses itens têm status
`suspicious`, a lista `findings` e o campo `origin`.

## Quarentena

Um arquivo com alerta (correspondência ou suspeito) pode ser **isolado**:

- na lista de resultados, selecione-o e clique em **Isolar**;
- nos alertas da guarda (**Configurar…**), use **Isolar selecionado…**.

O GGUARD sempre pede confirmação. O arquivo é copiado **embaralhado** para
`%LOCALAPPDATA%\GGUARD\quarentena`, a cópia é conferida e só então o
original é apagado. Se o arquivo estiver em uso, nada é movido. Embaralhado,
ele não pode ser executado nem aberto por engano.

Em **Quarentena…** (janela principal ou menu da bandeja) é possível:

- **Restaurar…**: devolve o arquivo ao lugar original, conferindo o SHA-256.
  Se já existir um arquivo com o mesmo nome, restaura como
  `nome (restaurado).ext`, sem sobrescrever nada. Com **confiar neste arquivo**
  marcado (padrão), o SHA-256 vai para `%LOCALAPPDATA%\GGUARD\confiaveis.json`
  e o GGUARD não alerta mais sobre ele — útil para alarmes falsos;
- **Excluir definitivamente…**: apaga para sempre (pede confirmação).

Pelo terminal:

```powershell
python -m gguard quarantine list
python -m gguard quarantine add "C:\Users\voce\Downloads\boleto.pdf.exe"
python -m gguard quarantine restore 1a2b3c4d --trust
python -m gguard quarantine delete 1a2b3c4d
```

O GGUARD **nunca isola sozinho**: a guarda avisa e você decide.

Também há uma guarda pelo terminal:

```powershell
python -m gguard guard                         # pastas padrão
python -m gguard guard "D:\Downloads" --verbose  # pasta escolhida, mostra tudo
python -m gguard guard --no-drives              # sem pendrives
python -m gguard guard --whole                  # computador inteiro
```

## Motor ClamAV opcional

O GGUARD pode iniciar o executável oficial `clamscan` (Windows: normalmente
`clamscan.exe`) para uma varredura local pontual. ClamAV não é instalado,
baixado ou atualizado pelo GGUARD; não é necessário iniciar `clamd`. O usuário
precisa instalar/configurar ClamAV por conta própria e manter sua base local
atualizada fora do GGUARD. O GGUARD não verifica a idade/atualidade dessa base,
e ClamAV ausente ou sem base utilizável produz erro explícito, sem trocar para
o motor SHA-256.

Selecione o motor na GUI ou informe `--engine clamav` na CLI:

```powershell
python -m gguard scan "C:\caminho\para\analisar" --engine clamav
```

O GGUARD procura `clamscan`/`clamscan.exe` no `PATH`. Para indicar outro
executável explicitamente:

```powershell
python -m gguard scan "C:\caminho\para\analisar" `
  --engine clamav `
  --clamav-executable "C:\caminho\para\clamscan.exe"
```

No Windows, a descoberta automática também verifica locais padrão de
instalação sob `Program Files` e `LOCALAPPDATA\Programs`. Na GUI, use
**Definir…** para selecionar `clamscan.exe`; o caminho fica salvo para esse
usuário e continua disponível após reiniciar o aplicativo. **Automático**
remove essa escolha e volta a procurar no `PATH` e nos locais padrão. A variável
de ambiente continua opcional para uso avançado:

```powershell
$env:GGUARD_CLAMSCAN_PATH = "C:\caminho\para\clamscan.exe"
python -m gguard gui
```

Use uma distribuição oficial obtida diretamente do projeto ClamAV. O GGUARD
confirma que o caminho existe, mas não valida assinatura digital ou
autenticidade do executável configurado; a escolha do binário é responsabilidade
do usuário.

A seleção do motor ClamAV não configura, por si só, um executável. Se a busca
automática não o encontrar, a GUI informa isso e orienta a clicar em **Definir…**
para escolher o `clamscan.exe` da instalação local; a instrução permanece
visível sem depender de tooltip.
Durante a análise, linhas de resultado do `clamscan` atualizam o estado da GUI.
Cancelar encerra somente o processo filho iniciado pelo GGUARD (terminação e,
se necessário, encerramento forçado após timeout); resultados já emitidos são
mantidos e o relatório fica parcial. O comando é iniciado sem shell, com
argumentos separados, somente flags de leitura e sem opções de remoção, cópia
ou quarentena. Pastas usam varredura recursiva e links simbólicos não são
seguidos.

Ao selecionar ClamAV, a GUI consulta em segundo plano `clamscan --version` e,
quando disponíveis ao lado do executável, `sigtool -i` para os arquivos locais
`main`, `daily` e `bytecode`. Para ver as mesmas informações na CLI:

```powershell
python -m gguard clamav-info
```

O mecanismo, revisão/data diária carregada e metadados de cada arquivo `.cvd`
ou `.cld` aparecem separadamente. Se o executável, `sigtool`, arquivo de base,
versão ou data não puderem ser encontrados/lidos, o GGUARD exibe
**“não foi possível determinar”** em vez de inferir um valor. Os arquivos de
base lidos para os metadados são os que ficam no diretório `database` ao lado
do `clamscan`; se a instalação estiver configurada para outro diretório, os
metadados detalhados podem não representar essa configuração. A informação de
versão/data não é prova de que a base esteja atualizada. Quando a data inclui
fuso horário e pode ser interpretada, a GUI e `clamav-info` também mostram a
idade do metadado de compilação em relação ao relógio local. Data ausente,
inválida ou futura resulta em idade desconhecida. Essa duração é apenas
descritiva: o GGUARD não aplica um limite para chamar definições de recentes
ou desatualizadas e não verifica sua atualidade.

Os códigos de saída do ClamAV são preservados: `0` significa que não houve
detecções, `1` indica detecção e `2` indica erro. Resultados por arquivo
separam detecções de erros. “Sem detecção pelo ClamAV” não significa que o
arquivo esteja seguro; verifique e atualize as assinaturas diretamente pelo
ClamAV quando apropriado. Consulte a
[documentação oficial de varredura do ClamAV](https://docs.clamav.net/manual/Usage/Scanning.html).

**Compatibilidade verificada:** esta implementação e seus testes com executável
falso foram validados no Windows. A documentação oficial do ClamAV descreve o
uso de `clamscan.exe` no Windows e `clamscan` em Unix-like, mas a integração
GGUARD não foi executada contra uma instalação real do ClamAV nem validada
runtime no Linux/macOS. A existência de `clamscan` nesses sistemas, por si só,
não é declaração de suporte testado.

Para instalar o comando `gguard` no ambiente Python ativo:

```powershell
python -m pip install -e .
gguard scan "C:\caminho\para\analisar"
```

## Exportar relatório JSON

O relatório é opcional e só é gravado quando você informa um destino. Na CLI:

```powershell
python -m gguard scan "C:\caminho\para\analisar" --json-report ".\relatorio.json"
```

O comando não sobrescreve um arquivo existente; escolha outro caminho para
salvar ou renomeie/remova o anterior manualmente. Na GUI, use **Salvar relatório
JSON**, escolha o destino e confirme explicitamente se deseja substituir um
arquivo existente. A escrita usa arquivo temporário no mesmo diretório e
instalação atômica; em caso de falha, o arquivo anterior é preservado e não é
mostrado aviso de sucesso. Cancelar o diálogo não cria nenhum relatório.

O JSON UTF-8 legível inclui versão do schema, data/hora de geração, caminho
analisado, motor utilizado, estado `complete` ou `interrupted`, contagens,
avisos e resultados por arquivo (caminho, classificação, SHA-256 quando
disponível, registro de assinatura completo ou erro). Para ClamAV registra
também o executável, código de saída e diagnósticos. Análises interrompidas são
marcadas como parciais e incluem aviso de que os itens restantes não foram
analisados. Arquivos não classificados vêm acompanhados do aviso de que isso
não significa que estejam seguros; resultados ClamAV sem detecção também têm
essa ressalva. O relatório não inclui o conteúdo dos arquivos verificados.

## Assinaturas online (MalwareBazaar)

O [MalwareBazaar](https://bazaar.abuse.ch/), do abuse.ch, publica os SHA-256 de
amostras de malware enviadas por pesquisadores. O GGUARD baixa essas listas e
qualquer arquivo com o mesmo SHA-256 vira alerta **vermelho** (com o nome da
família quando o MalwareBazaar informa, ex.: “AgentTesla (MalwareBazaar)”).
Nada é apagado ou isolado sozinho.

**Chave grátis (obrigatória para baixar):** desde 2025 o abuse.ch só libera os
downloads com uma *Auth-Key*. Entre em <https://auth.abuse.ch/>, faça login
(Google, GitHub, LinkedIn…), gere a chave e cole no GGUARD em **Configurar… →
Assinaturas online… → Salvar chave**. Ela fica em `chave-abusech.bin` na pasta
de dados, protegida pelo Windows (DPAPI: só o seu usuário consegue abrir), e
nunca aparece em log, auditoria ou mensagem de erro.

- **Atualizar agora (últimas 48 h):** baixa `recent.csv` (centenas de hashes,
  poucos KB). Com a chave salva, a guarda faz isso sozinha a cada 6 h; os
  hashes se acumulam no banco local.
- **Baixar base completa…:** `sha256_full.txt.zip`, centenas de milhares de
  hashes (dezenas de MB; o banco local passa de 100 MB). Opcional.
- **Importar arquivo…:** para quando a rede bloqueia o download (ex.: PC da
  empresa com proxy). Baixe a lista pelo navegador, logado no site do
  MalwareBazaar, e importe o `.csv`, `.txt` ou `.zip`. Não precisa de chave.

O abuse.ch pede no máximo 1 download da lista recente a cada 5 min e da base
completa a cada 1 h; o GGUARD respeita esses limites. Os hashes ficam em
`assinaturas-online.sqlite3` e são consultados na hora, então uma atualização
vale imediatamente, sem reiniciar a guarda. Cada atualização (ou falha) entra
na **Auditoria**.

Pela linha de comando:

```powershell
python -m gguard assinaturas chave          # pede a Auth-Key sem mostrar na tela
python -m gguard assinaturas atualizar      # lista recente (48 h)
python -m gguard assinaturas atualizar --completa
python -m gguard assinaturas importar C:\Users\voce\Downloads\recent.csv
python -m gguard assinaturas status
python -m gguard assinaturas apagar-chave
```

**Limite honesto:** hash é uma impressão digital exata. Basta mudar 1 byte do
malware para o hash mudar, então essa lista pega cópias idênticas de amostras
conhecidas — ótima para downloads e anexos que circulam igual para muita gente,
fraca contra malware novo ou reempacotado. As regras de suspeita, a proteção
contra ransomware e o monitor de programas continuam sendo as outras camadas.

## Base local de assinaturas

A base empacotada em `gguard/data/signatures.json` usa o schema versionado
`schema_version: 1` e começa vazia; os hashes reais vêm das
[assinaturas online](#assinaturas-online-malwarebazaar). Uma entrada contém a
detecção, a procedência e uma ou mais variantes SHA-256:

```json
{
  "schema_version": 1,
  "signatures": [
    {
      "id": "identificador-estavel",
      "name": "Nome da detecção",
      "description": "Descrição concisa do que o hash representa.",
      "source": "Publicação, fornecedor ou repositório consultado",
      "sha256": [
        "64 caracteres hexadecimais do SHA-256"
      ],
      "reviewed_at": "AAAA-MM-DD",
      "revision": 1,
      "source_url": "https://fonte-verificavel.example/relatorio"
    }
  ]
}
```

`source_url` é opcional; quando presente, precisa ser HTTPS. O programa só
registra a URL: não faz requisições. Campos obrigatórios: `id`, `name`,
`description`, `source`, `sha256` (lista não vazia), `reviewed_at` (data ISO
`AAAA-MM-DD`) e `revision` (inteiro positivo). O `id` deve ser estável e conter
até 64 caracteres alfanuméricos, ponto, hífen ou sublinhado. Campos extras e
versões de schema desconhecidas são rejeitados.

```json
{
  "schema_version": 1,
  "signatures": [
    {
      "id": "identificador-estavel",
      "name": "Nome da detecção",
      "description": "Descrição concisa.",
      "source": "Fonte consultada",
      "sha256": ["64 caracteres hexadecimais do SHA-256"],
      "reviewed_at": "AAAA-MM-DD",
      "revision": 1
    }
  ]
}
```

Um mesmo registro pode listar hashes distintos da mesma detecção. Cada hash e
cada `id` precisam ser únicos na base; duplicatas e conflitos são rejeitados,
nunca resolvidos por precedência. Antes de adicionar uma entrada, confirme que
a fonte é verificável e que o SHA-256 corresponde à referência publicada.
Registre a procedência em `source` e, se existir, o link direto em `source_url`;
anote a data da revisão e incremente `revision` ao revisar o registro. Revise
alterações de assinaturas como código e rode os testes antes de distribuir uma
nova versão. Não adicione amostras ou arquivos suspeitos ao projeto.

**Compatibilidade:** o formato anterior
`{"signatures": [{"sha256": "...", "name": "..."}]}` continua sendo aceito.
Para esses registros legados, o GGUARD marca proveniência, data e revisão como
não informadas; a detecção é exibida com um identificador derivado do hash.
Novas entradas devem usar exclusivamente o schema versionado. JSON truncado ou
vazio, formato misturado, hashes inválidos/duplicados e metadados ausentes
produzem erro explícito, sem fallback silencioso.

Para usar outra base local, mantenha o arquivo versionado no formato acima e
informe seu caminho na CLI:

```powershell
python -m gguard scan "C:\caminho\para\analisar" --signatures ".\minhas-assinaturas.json"
```

Uma base vazia válida contém `"schema_version": 1` e `"signatures": []`.
Arquivos sem correspondência são apresentados como **não classificados**; isso
não prova que estejam seguros. Além das assinaturas, o motor aplica as regras
de suspeita descritas abaixo; não há análise comportamental nem atualização
automática.

Links simbólicos são ignorados para evitar seguir arquivos ou pastas apontados
por eles. Erros de leitura são apresentados no relatório. O GGUARD não acessa a
rede nem solicita permissões elevadas. A chamada opcional ao ClamAV é uma
análise manual local; a execução em segundo plano é feita apenas pela guarda
24h, com o motor SHA-256.

## Testes

```powershell
python -m unittest discover -s tests -v
```

## Qualidade e auditoria do projeto

As ferramentas de qualidade são opcionais e não fazem parte da instalação de
execução:

```powershell
python -m pip install -e ".[development]"
ruff check gguard tests
mypy gguard
bandit -r gguard -q
pip-audit --progress-spinner off
```

Essas ferramentas são estáticas ou de auditoria local. `pip-audit` pode consultar
fontes externas para obter a base de vulnerabilidades, portanto sua execução é
opcional e não ocorre automaticamente pelo GGUARD. Resultados devem ser
revisados no contexto da dependência e da plataforma; ausência de finding não
constitui certificação do aplicativo.

## Escopo

Este é um protótipo educativo. **Não é um antivírus completo ou produto certificado
e não deve ser usado como substituto de uma solução de segurança estabelecida.**
A integração ClamAV não torna o GGUARD certificado. As assinaturas só detectam
arquivos cujo SHA-256 esteja na base local — que vem **vazia**. As regras de
suspeita pegam truques comuns, mas não reconhecem vírus “bem-feitos” que não
usam nenhum desses truques. O GGUARD vê o arquivo logo depois que ele chega,
mas não impede que ele seja executado. Não há
atualização automática de assinaturas, bloqueio de execução ou análise
comportamental. Os dados persistentes são o histórico de detecções e
suspeitos, a quarentena e a lista de arquivos confiáveis, todos em
`%LOCALAPPDATA%\GGUARD`. O GGUARD não envia dados pela rede, não contém credenciais/segredos e
não solicita privilégios elevados.
Exportação de relatório é explícita; contém caminhos e resultados da análise,
portanto escolha um destino apropriado. Erros de gravação são reportados, e a
exportação CLI cria sem sobrescrever; a GUI só substitui após confirmação.

## Abrir relatório para investigação

Na GUI, **Abrir…** (acima da lista de resultados) carrega apenas arquivos JSON GGUARD com
`schema_version: 1`. O programa valida a estrutura, os tipos, as contagens e
os registros antes de aceitar o arquivo; versões incompatíveis, chaves
duplicadas e conteúdo inválido são rejeitados sem substituir a lista atual.
A interface mostra o resumo total, mas a lista de investigação contém somente
correspondências e erros. Selecione um deles e use **Investigar selecionado**
ou dê duplo clique para abrir a explicação contextual já disponível. Itens
sem detecção e não classificados aparecem nas contagens, mas não são tratados
como seguros. O importador lê o JSON como dados: não executa conteúdo nem abre
caminhos/URLs encontrados no relatório. A versão atual limita a leitura a
25 MiB e 100.000 resultados.

## Licença

Código aberto sob a [licença MIT](LICENSE). Fornecido no estado em que se
encontra, sem garantias.
