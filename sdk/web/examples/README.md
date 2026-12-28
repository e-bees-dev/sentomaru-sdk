# Exemplos mínimos do Shield

Só leitura e prova; não vão no pacote npm. `plain/` não usa framework, e `angular/` usa Angular 22 compilado (AOT). O servidor de teste está em `verification/web_shield_browser/server.mjs`.

O que o cliente escreve está em `plain/shield.mjs` e `angular/src/shield.ts`. O resto dos arquivos é tela.

A configuração `http-client` do `angular.json` mostra a segunda forma para API que autentica por cabeçalho: `shield-http-client.ts`, `http-client-fetch.ts` e `main-http-client.ts` levam as chamadas do escudo pelos interceptores da aplicação. A primeira forma, a opção `headers`, está no README do pacote.
