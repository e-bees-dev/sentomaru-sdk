package br.com.ebees.sentomaru.lab.tecnicas.a11y

import android.app.Activity
import android.graphics.Color
import android.os.Bundle
import android.widget.TextView

/** Shows what the operator must do by hand; this app does nothing on its own. */
class InstrucoesActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(TextView(this).apply {
            text = "Laboratório Sentomaru (plano 44). Ative este serviço em Configurações > Acessibilidade e abra o app-alvo. O serviço só lê e toca o app-alvo do laboratório. Desative ao terminar."
            textSize = 18f
            setTextColor(Color.BLACK)
            setBackgroundColor(Color.WHITE)
            setPadding(48, 96, 48, 48)
        })
    }
}
