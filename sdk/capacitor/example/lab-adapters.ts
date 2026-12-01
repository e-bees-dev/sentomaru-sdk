// Adaptadores do laboratorio sobre os plugins do Capacitor (HTTP nativo, arquivo no armazenamento do app, configuracao do build).
// Finos de proposito: `request`, `appendFile` e `fetchFn` sao injetados para o teste (lab.test.mjs) rodar sem aparelho.

export interface LabHttpReply { status: number; text: string }
export interface LabHttp { post(url: string, headers: Record<string, string>, bodyText: string): Promise<LabHttpReply> }
export interface LabFiles { append(line: string): Promise<void> }

type HttpRequest = (o: { url: string; method: string; headers: Record<string, string>; data: string; responseType: 'text' }) => Promise<{ status: number; data?: unknown }>;

/** POST pelo HTTP nativo (CapacitorHttp): sem CORS e com o corpo enviado byte a byte (string com Content-Type JSON vai cru). Falha de rede = NetworkError. */
export function makeHttp(request: HttpRequest): LabHttp {
  return {
    async post(url, headers, bodyText) {
      let reply: { status: number; data?: unknown };
      try {
        reply = await request({ url, method: 'POST', headers, data: bodyText, responseType: 'text' });
      } catch {
        throw Object.assign(new Error('NetworkError'), { code: 'NetworkError' });
      }
      const data = reply.data;
      return { status: reply.status, text: typeof data === 'string' ? data : data === undefined || data === null ? '' : JSON.stringify(data) };
    },
  };
}

type AppendFile = (o: { path: string; data: string }) => Promise<unknown>;

/** `lab.log` no armazenamento do app (Directory.Data): uma linha por vez, ja redigida pelo nucleo. */
export function makeFiles(appendFile: AppendFile): LabFiles {
  return { async append(line) { await appendFile({ path: 'lab.log', data: line }); } };
}

/** lab-config.json empacotado com o app no build (fora do repositorio). Ausente ou invalido = null (o nucleo avisa). */
export async function loadConfig(fetchFn: (url: string) => Promise<{ ok: boolean; json(): Promise<unknown> }>): Promise<unknown> {
  try {
    const r = await fetchFn('lab-config.json');
    return r.ok ? await r.json() : null;
  } catch {
    return null;
  }
}
