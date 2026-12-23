// public entry. `Sentomaru` is the facade over the native module; tests use `createSentomaru` with a fake native.
import { NativeModules, TurboModuleRegistry } from 'react-native';
import { createSentomaru } from './bridge.ts';
import type { NativeSentomaru } from './types.ts';

// New architecture (bridgeless): a TurboModule is not always reachable through NativeModules; ask the registry too (get, not
// getEnforcing: a missing module still fails closed at first use, below).
const native = (NativeModules.Sentomaru ?? TurboModuleRegistry.get('Sentomaru')) as NativeSentomaru | undefined;

/** Fails closed at first use, not at import: an app that never calls the SDK is not broken by a missing native module. */
export const Sentomaru = createSentomaru({
  call: (method, args) => {
    if (!native) return Promise.reject({ code: 'NotInitialized', message: 'Sentomaru native module is not linked' });
    return native.call(method, args);
  },
}, 'react_native');

export { createSentomaru } from './bridge.ts';
export * from './types.ts';
export * from './userMessage.ts';
export * from './location.ts';
export { buildSignalsHeader, signalsHeader, mergeSignalsOptional, SIGNALS_HEADER_NAME, SIGNALS_HEADER_MAX, SIGNALS_CATALOG_VERSION } from './signalsHeader.ts';
