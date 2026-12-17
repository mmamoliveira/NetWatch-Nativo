# NetWatch Nativo 3.5

Aplicativo Windows para monitoramento ICMP, traceroute/MTR e diagnóstico de portas com TCP Ping. Inclui histórico de latência, prioridades, mapa de dispositivos e relatórios CSV.

## Executar no Windows

Baixe o `NetWatch.exe` na [página de releases](https://github.com/mmamoliveira/NetWatch-Nativo/releases/latest) para executar a versão portátil.

Para gerar o executável, use Python 3.10 ou posterior de 64 bits com Tcl/Tk. Execute `gerar_exe.bat` na pasta do projeto. O resultado é `dist\NetWatch.exe`, que inclui o runtime e funciona no computador de destino sem instalar Python. Para gerar o pacote em pasta, execute `gerar_exe.bat pasta` e distribua a pasta `dist\NetWatch` completa.

Para executar a partir do fonte, use `python monitor_ping.py`.

Consulte o [guia de uso](LEIA-ME.txt) para conhecer o perfil /19, os controles de prioridade e os detalhes de cada teste.
