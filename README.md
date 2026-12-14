"# python-final-project" 


Ivaniciuc Teodor-Arsenie 
3A2

## Rulare

Doar pe Windows, din PowerShell deschis ca Administrator (socket-ul raw cere drepturi de admin):

    python -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements.txt
    .\.venv\Scripts\python.exe src\main.py

Trafic HTTP de test, din alt terminal: `curl.exe http://example.com`

Taste: `f` filtre (metode separate prin virgulă, IP sursă, IP destinație), `Esc` înapoi la tabel, `Enter` detaliile cererii, `q` ieșire.

## Teste

    .\.venv\Scripts\python.exe -m pytest



http://httpbin.org