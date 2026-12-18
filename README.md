#Log-analyseværktøj.
Et log-analyseværktøj i Python, der automatisk genkender logformatet, finder sikkerhedsrelevante sikkerhedshændelser og viser et overbliv i terminalen.
Programmet understøtter to logformater:
Linux-serverlog 
B2B-API-log

#Sådan eksekveres programmet
-> programmet skal køres fra projektets rodmappe: Eksamensprojekt-1-semester
-> Tjek med kommandoen pwd at du står det rigtige sted

Programmet bruger tredjepartsbiblioteket tabulate, som installeres i et virtuelt miljø. Programmet skal derfor køres med det virtuelle miljøs fortolker.
```
Først klones repoet, og projektet åbnes:
git clone - "repo-url"
```
Lav det virtuelle miljø. Stå i projektmappen Eksamensprojekt-1-semester og skriv kommandoen:
```
python -m venv .venv
```
Installer pakkekravet tabulate i miljøet som man kan se i requirments.txt med kommandoen:
```
.\.venv\Scripts\python.exe -m pip install -r requirements.txt  
```
Kør så programmet med miljøets pythonfortolker med kommandoen:
```
.\.venv\Scripts\python.exe main.py
```
Når programmet bedre om det, så skriv stien til logfilen fx logs/linux_server.log eller logs/b2b_api.log
