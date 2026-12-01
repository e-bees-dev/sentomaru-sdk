#nullable enable
using UnityEngine;

// Splash do laboratorio: fundo em gradiente azul-marinho, halo suave atras do logo, entrada com fade e escala,
// barra fina de carregamento e saida em fade. Ao terminar liga o componente `next` (a tela de eventos).
public class SentomaruSplash : MonoBehaviour
{
    public MonoBehaviour? next;
    public float fadeIn = 0.9f, hold = 1.6f, fadeOut = 0.6f;
    public string caption = "Laboratório de eventos · HML";

    private Texture2D _logo = null!, _gradient = null!, _halo = null!, _pixel = null!;
    private float _t;

    private void Awake()
    {
        _logo = Resources.Load<Texture2D>("sentomaru-logo");
        _gradient = Gradient(new Color32(0x06, 0x0A, 0x1C, 255), new Color32(0x0C, 0x1D, 0x4A, 255));
        _halo = Radial(256, new Color32(0x2A, 0x6B, 0xFF, 255));
        _pixel = new Texture2D(1, 1); _pixel.SetPixel(0, 0, Color.white); _pixel.Apply();
        if (next != null) next.enabled = false;
        Screen.sleepTimeout = SleepTimeout.NeverSleep;
    }

    private static Texture2D Gradient(Color top, Color bottom)
    {
        var t = new Texture2D(1, 256, TextureFormat.RGBA32, false) { wrapMode = TextureWrapMode.Clamp };
        for (int y = 0; y < 256; y++) t.SetPixel(0, y, Color.Lerp(bottom, top, y / 255f));
        t.Apply(); return t;
    }

    private static Texture2D Radial(int n, Color c)
    {
        var t = new Texture2D(n, n, TextureFormat.RGBA32, false) { wrapMode = TextureWrapMode.Clamp };
        for (int y = 0; y < n; y++)
            for (int x = 0; x < n; x++)
            {
                float d = Vector2.Distance(new Vector2(x, y), new Vector2(n / 2f, n / 2f)) / (n / 2f);
                float a = Mathf.Clamp01(1f - d); a = a * a * 0.55f;
                t.SetPixel(x, y, new Color(c.r, c.g, c.b, a));
            }
        t.Apply(); return t;
    }

    private static float Ease(float x) => x * x * (3f - 2f * x);

    private void Update()
    {
        _t += Time.unscaledDeltaTime;
        if (_t >= fadeIn + hold + fadeOut)
        {
            if (next != null) next.enabled = true;
            enabled = false;
        }
    }

    private void OnGUI()
    {
        float w = Screen.width, h = Screen.height;
        float inT = Ease(Mathf.Clamp01(_t / fadeIn));
        float outT = 1f - Ease(Mathf.Clamp01((_t - fadeIn - hold) / fadeOut));
        float a = inT * outT;

        GUI.color = new Color(1, 1, 1, outT);
        GUI.DrawTexture(new Rect(0, 0, w, h), _gradient);

        float lw = w * 0.72f, lh = lw * (_logo != null ? _logo.height / (float)_logo.width : 1f / 3f);
        float scale = Mathf.Lerp(0.94f, 1f, inT);
        var c = new Vector2(w / 2f, h * 0.44f);

        float hs = lw * 1.5f;
        GUI.color = new Color(1, 1, 1, a * (0.85f + 0.15f * Mathf.Sin(_t * 1.6f)));
        GUI.DrawTexture(new Rect(c.x - hs / 2f, c.y - hs / 2f, hs, hs), _halo);

        GUI.color = new Color(1, 1, 1, a);
        if (_logo != null)
            GUI.DrawTexture(new Rect(c.x - lw * scale / 2f, c.y - lh * scale / 2f, lw * scale, lh * scale), _logo, ScaleMode.StretchToFill, true);

        var style = new GUIStyle(GUI.skin.label)
        {
            alignment = TextAnchor.MiddleCenter,
            fontSize = Mathf.RoundToInt(Mathf.Max(14f, h * 0.018f)),
            normal = { textColor = new Color(0.72f, 0.80f, 0.95f, a * 0.85f) },
        };
        GUI.color = Color.white;
        GUI.Label(new Rect(0, c.y + lh * 0.75f, w, h * 0.05f), caption, style);

        // barra fina de carregamento perto da base
        float bw = w * 0.34f, bh = Mathf.Max(3f, h * 0.0035f);
        var bar = new Rect((w - bw) / 2f, h * 0.88f, bw, bh);
        GUI.color = new Color(1, 1, 1, 0.12f * a);
        GUI.DrawTexture(bar, _pixel);
        float p = Mathf.Clamp01(_t / (fadeIn + hold));
        GUI.color = new Color(0.30f, 0.62f, 1f, a);
        GUI.DrawTexture(new Rect(bar.x, bar.y, bar.width * Ease(p), bar.height), _pixel);
        GUI.color = Color.white;
    }
}
