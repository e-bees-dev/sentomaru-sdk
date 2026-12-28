import { HttpClient, HttpErrorResponse } from '@angular/common/http';
import { Component, inject, signal } from '@angular/core';
import { firstValueFrom } from 'rxjs';
import { notice, shield } from './shield';

@Component({
  selector: 'app-root',
  template: `
    <p id="notice" role="status">{{ notice() }}</p>
    <label>Senha <input #password id="password" type="password"></label>
    <button id="login" (click)="post('api/login', { user: 'ana', password: password.value })">Entrar</button>
    <button id="passkey" (click)="passkey()">Cadastrar passkey</button>
    <button id="pay" (click)="post('api/pay', { total: 100 })">Pagar</button>
    <output id="result">{{ result() }}</output>`,
})
export class App {
  private readonly http = inject(HttpClient);
  readonly notice = notice;
  readonly result = signal('');

  async passkey() { this.result.set((await shield.presence.register()).outcome); }
  async post(path: string, body: unknown) {
    this.result.set('...');
    try {
      this.result.set(String((await firstValueFrom(this.http.post(path, body, { observe: 'response' }))).status));
    } catch (error) {
      this.result.set(error instanceof HttpErrorResponse ? String(error.status) : (error as Error).name);
    }
  }
}
