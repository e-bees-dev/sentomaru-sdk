#nullable enable
using UnityEngine;

// Coloque este componente num GameObject de uma cena vazia: ele monta a abertura (logo) e, ao fim dela, liga a tela de eventos.
public class SentomaruLabBootstrap : MonoBehaviour
{
    private void Awake()
    {
        var lab = gameObject.AddComponent<SentomaruEventLab>();
        var splash = gameObject.AddComponent<SentomaruSplash>();
        splash.next = lab;
    }
}
