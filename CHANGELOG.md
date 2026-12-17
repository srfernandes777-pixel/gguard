# Histórico de versões

## [Próxima versão] — ainda não publicada

- **Aviso de versão nova**: uma vez por dia o GGUARD consulta no GitHub se saiu
  versão nova e avisa pela bandeja; clicar no aviso abre a página oficial de
  download. Ele **nunca baixa nem instala nada sozinho**, só aceita links do próprio
  repositório e não envia nenhuma informação sua. Dá para procurar na hora em
  **Procurar atualizações** (menu da bandeja) e desligar o aviso em Configurar.

- Fechar o painel logo depois de uma consulta do ClamAV ou de uma análise não
  derruba mais o programa. O Qt avisa que uma tarefa em segundo plano terminou um
  instante antes de ela acabar de fato; agora o painel espera esse instante.

## [1.1.0] — 2026-12-17

### Novo
- **Botão direito na Auditoria**: num alerta de arquivo dá para **isolar na
  quarentena**, **confiar**, **ignorar a pasta**, **abrir o local** no Explorer,
  copiar o caminho ou ver os detalhes. "Confiar" confere o arquivo de novo: se ele
  mudou depois do alerta, pede para analisar outra vez antes. Alertas de pasta
  inteira (ransomware) e de ferramentas do Windows (PowerShell…) não oferecem
  isolar nem confiar.

### Correção importante (Windows)
- O GGUARD não trava mais os arquivos que está analisando. Antes, enquanto ele lia
  um arquivo, o Windows impedia outros programas de **renomear ou apagar** esse
  arquivo, o que podia dar "arquivo em uso" quando o navegador terminava um
  download (`.crdownload` → `.exe`) ou quando um programa salvava gravando num
  temporário e renomeando (FL Studio, editores, Office). Agora ele abre os arquivos
  do jeito dos antivírus (`FILE_SHARE_DELETE`), deixando os outros programas
  trabalharem normalmente.

### Menos alarme falso de ransomware
- `.wav` e `.bmp` saíram da regra do "conteúdo embaralhado": formas de onda do
  FL Studio e fotos já são aleatórias por natureza e disparavam alerta quando o
  OneDrive sincronizava.
- Os "processos suspeitos" do alerta só mostram quem grava de verdade (512 KB/s
  ou mais). Indexação do Windows e cache do navegador, que gravam alguns KB/s,
  não aparecem mais.
- Dentro do OneDrive, Google Drive ou Dropbox, mudança em massa sem nenhum outro
  programa gravando pesado vira **atenção** (laranja, "provável sincronização")
  em vez do alerta vermelho. Bilhete de resgate e arquivo-isca continuam sempre
  vermelhos.

### Qualidade (sugestões do teste externo)
- Versões das bibliotecas fixadas em `constraints.txt` e usadas nos testes do
  GitHub, no Release e no `build.bat`: o que é testado é exatamente o que vai no
  instalador (antes os testes usavam um watchdog mais novo que o do instalador).
  O `pyproject.toml` ganhou limite de versão maior (PySide6 < 7, watchdog < 8,
  psutil < 8).
- A linha de status do ClamAV ganhou 4 px de folga, porque em fontes um pouco
  maiores a última linha podia ser cortada.
- Testes sensíveis ao ambiente ficaram mais robustos: o da altura do texto tem
  tolerância, e o do "processo que mais grava" mede duas vezes e é pulado (com
  explicação) onde o sistema não informa a gravação por processo.
- Os testes não deixam mais processos nem banco de dados abertos, e o banco das
  assinaturas online fecha sozinho quando o programa termina.

## [1.0.2] — 2026-12-16

- Release com nomes fixos (`GGUARD-Instalador.exe` e `GGUARD-Portatil.zip`): o link
  "última versão" do site sempre baixa a mais nova.
- Configurar: os botões de baixo foram para duas fileiras, porque numa só os textos
  ficavam cortados.
- Windows: pastas ignoradas também funcionam com nomes curtos de pasta (ex.: `DANIEL~1`),
  e o pedido do instalador para fechar o GGUARD não se perde mais.
- Uma conexão vazia ao painel não abre mais a janela.

## [1.0.1] — 2026-12-16

### Menos alarme falso
- O nome suspeito só conta em arquivos que rodam código ou carregam programas.
  Imagens, presets (`.fst`), `.nfo` e textos com "crack" no nome não alertam mais.
- "patcher" e "bypass" deixaram de contar sozinhos, porque são termos comuns em
  áudio e plugins (o Patcher é um plugin do próprio FL Studio). "UAC bypass",
  "AMSI bypass" e "crack patcher" continuam alertando.
- As palavras da sua lista (`palavras-suspeitas.txt`) continuam valendo para
  qualquer tipo de arquivo.

### Novo
- **Confiar…** direto nos últimos alertas, com vários de uma vez (Ctrl/Shift).
- **Pastas ignoradas…**: pastas que a guarda, a verificação ao ligar e a agendada
  não analisam. O anti-ransomware continua valendo nelas.

## [1.0.0] — 2026-12-16

Primeira versão estável, com instalador para Windows.

### Instalação
- **Instalador** (`GGUARD-1.0.0-instalador.exe`) só para o seu usuário, sem pedir
  administrador. Cria o atalho no Menu Iniciar, opcionalmente o atalho na Área de
  Trabalho e o "Iniciar com o Windows", e aparece em Aplicativos instalados para
  desinstalar.
- **Atualizar** por cima fecha o GGUARD com calma (`GGUARD.exe --parar`) e mantém
  configurações, quarentena, histórico e assinaturas.
- **Desinstalar** fecha tudo, remove os arquivos-isca e pergunta se deve apagar
  também os dados. A resposta padrão é manter.
- **Versão portátil** (`GGUARD-1.0.0-portatil.zip`): extraia e abra, sem instalar.
- O executável traz nome, versão e descrição nas propriedades do arquivo, e as
  notificações aparecem como **GGUARD**, não como "Python".
- **Release automático**: ao enviar uma tag `v*`, o GitHub Actions roda os testes,
  gera o instalador e o portátil e publica o Release.

### Proteção (o que a 1.0 reúne)
- **Guarda 24h** como serviço em segundo plano: funciona com o painel fechado,
  reinicia sozinha se cair e tem cache de hashes.
- **Regras de suspeita**: extensão dupla, nome invertido, programa disfarçado,
  atalhos perigosos, scripts baixados, pirataria/cheats/ferramentas de ataque,
  falso processo do Windows e pasta Inicializar. Termos de segurança (vírus,
  malware…) ficam numa opção à parte.
- **Pendrives e HDs externos**: verificação ao conectar e vigilância enquanto
  estiverem conectados.
- **Computador inteiro**, opcional, com filtro de tipos de risco.
- **Anti-ransomware**: muitas renomeações ou regravações seguidas, notas de
  resgate e arquivos-isca, com indicação do processo responsável.
- **Programas abertos**: PowerShell escondido ou codificado, mshta, certutil,
  regsvr32, macros que abrem prompt e correlação com arquivos recém-baixados.
- **Assinaturas online** do MalwareBazaar (abuse.ch): atualização a cada 6 h com
  chave grátis, base completa opcional e importação manual.
- **Verificação completa agendada**: diária ou semanal, recupera o horário perdido
  com o PC desligado e espera a tomada no notebook. Inclui o botão "Verificar agora".
- **Quarentena** embaralhada e assinada, com restauração conferida e lista de
  confiáveis.
- **Auditoria** de tudo o que aconteceu, por quê e o que foi feito.
- **Integridade**: a quarentena, os confiáveis e os registros têm assinatura HMAC
  com chave protegida pelo Windows (DPAPI).

## [0.12.0]
- Verificação completa agendada e botão "Verificar agora".

## [0.11.0] – [0.11.2]
- Assinaturas online do MalwareBazaar.
- Mensagens claras para chave recusada, bloqueio da rede/Cloudflare e e-mail não
  confirmado.

## [0.10.x]
- Menu da bandeja legível, termos de segurança como opção e painel abrindo no
  primeiro alerta logo após o boot.

## Ciclos 1 a 3
- Guarda como serviço, anti-ransomware, auditoria, vigilância de programas e
  integridade dos dados.
