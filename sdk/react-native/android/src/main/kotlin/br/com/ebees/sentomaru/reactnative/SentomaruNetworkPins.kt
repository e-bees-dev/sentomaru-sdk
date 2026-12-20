package br.com.ebees.sentomaru.reactnative

// G14 (#754): the pinning logic moved to sdk/hybrid-core (shared with Capacitor, Cordova and KMP); the React Native
// names stay as aliases, so `SentomaruNetworkPins.fromProfileSection` and the exception keep working here.
typealias SentomaruNetworkPins = br.com.ebees.sentomaru.hybrid.SentomaruNetworkPins
typealias SentomaruPinningRefusedException = br.com.ebees.sentomaru.hybrid.SentomaruPinningRefusedException
