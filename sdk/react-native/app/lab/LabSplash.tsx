// Abertura do laboratório, igual em todas as plataformas (docs/sdk/lab-eventos-especificacao-2026-11-18.md, seção 3):
// gradiente #060A1C -> #0C1D4A, halo radial #2A6BFF (opacidade máxima 0,55) pulsando de leve, logo a 72% da largura e
// 44% da altura (escala 0,94 -> 1,00 na entrada), legenda #B8CCF2, barra fina a 88% da altura. Entrada 0,9 s, parada
// 1,6 s, saída 0,6 s; depois chama onDone (sem toque obrigatório).
import React, { useEffect, useRef } from 'react';
import { Animated, Easing, Image, StyleSheet, View, useWindowDimensions } from 'react-native';

const FADE_IN = 900;
const HOLD = 1600;
const FADE_OUT = 600;
const TOP = [0x06, 0x0a, 0x1c];
const BOTTOM = [0x0c, 0x1d, 0x4a];
const STRIPS = 48;
const HALO_RINGS = 16;
// Camadas de 0,0487 de opacidade somam 0,55 no centro: 1 - (1 - 0,0487)^16.
const RING_ALPHA = 0.0487;

const strip = (i: number): string => {
  const f = i / (STRIPS - 1);
  const c = TOP.map((t, k) => Math.round(t + (BOTTOM[k]! - t) * f));
  return `rgb(${c[0]},${c[1]},${c[2]})`;
};

export function LabSplash({ onDone, caption = 'Laboratório de eventos · HML' }: { onDone: () => void; caption?: string }) {
  const { width: w, height: h } = useWindowDimensions();
  const enter = useRef(new Animated.Value(0)).current;
  const exit = useRef(new Animated.Value(1)).current;
  const bar = useRef(new Animated.Value(0)).current;
  const pulse = useRef(new Animated.Value(0)).current;

  useEffect(() => {
    const ease = Easing.inOut(Easing.ease);
    Animated.loop(
      Animated.sequence([
        Animated.timing(pulse, { toValue: 1, duration: 1960, easing: Easing.inOut(Easing.sin), useNativeDriver: true }),
        Animated.timing(pulse, { toValue: 0, duration: 1960, easing: Easing.inOut(Easing.sin), useNativeDriver: true }),
      ]),
    ).start();
    Animated.timing(bar, { toValue: 1, duration: FADE_IN + HOLD, easing: ease, useNativeDriver: false }).start();
    Animated.sequence([
      Animated.timing(enter, { toValue: 1, duration: FADE_IN, easing: ease, useNativeDriver: true }),
      Animated.delay(HOLD),
      Animated.timing(exit, { toValue: 0, duration: FADE_OUT, easing: ease, useNativeDriver: true }),
    ]).start(({ finished }) => {
      if (finished) onDone();
    });
    return () => {
      enter.stopAnimation();
      exit.stopAnimation();
      bar.stopAnimation();
      pulse.stopAnimation();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const logoW = w * 0.72;
  const logoH = logoW / 3; // o PNG é 3:1
  const cy = h * 0.44;
  const halo = logoW * 1.5;
  const a = Animated.multiply(enter, exit);
  const scale = enter.interpolate({ inputRange: [0, 1], outputRange: [0.94, 1] });
  const haloOpacity = Animated.multiply(a, pulse.interpolate({ inputRange: [0, 1], outputRange: [0.85, 1] }));
  const barWidth = bar.interpolate({ inputRange: [0, 1], outputRange: [0, w * 0.34] });

  return (
    <Animated.View style={[StyleSheet.absoluteFill, { opacity: exit }]} testID="lab-splash">
      <View style={StyleSheet.absoluteFill}>
        {Array.from({ length: STRIPS }, (_, i) => (
          <View key={i} style={{ flex: 1, backgroundColor: strip(i) }} />
        ))}
      </View>
      <Animated.View
        pointerEvents="none"
        style={{ position: 'absolute', left: w / 2 - halo / 2, top: cy - halo / 2, width: halo, height: halo, opacity: haloOpacity }}
      >
        {Array.from({ length: HALO_RINGS }, (_, i) => {
          const size = halo * (1 - i / HALO_RINGS);
          return (
            <View
              key={i}
              style={{
                position: 'absolute',
                left: (halo - size) / 2,
                top: (halo - size) / 2,
                width: size,
                height: size,
                borderRadius: size / 2,
                backgroundColor: `rgba(42,107,255,${RING_ALPHA})`,
              }}
            />
          );
        })}
      </Animated.View>
      <Animated.View
        style={{ position: 'absolute', left: w / 2 - logoW / 2, top: cy - logoH / 2, width: logoW, height: logoH, opacity: a, transform: [{ scale }] }}
      >
        <Image source={require('./assets/sentomaru-logo.png')} style={{ width: logoW, height: logoH }} resizeMode="contain" testID="lab-logo" />
      </Animated.View>
      <Animated.Text
        style={{ position: 'absolute', left: 0, right: 0, top: cy + logoH * 0.75, textAlign: 'center', color: '#B8CCF2', fontSize: Math.max(14, h * 0.018), opacity: Animated.multiply(a, 0.85) }}
      >
        {caption}
      </Animated.Text>
      <Animated.View style={{ position: 'absolute', left: w * 0.33, top: h * 0.88, width: w * 0.34, height: Math.max(3, h * 0.0035), backgroundColor: 'rgba(255,255,255,0.12)', opacity: a }}>
        <Animated.View style={{ height: '100%', width: barWidth, backgroundColor: '#4D9EFF' }} />
      </Animated.View>
    </Animated.View>
  );
}
