// public entry of the Cordova plugin (window.Sentomaru). Fails closed at first use: where there is no native plugin (browser),
// cordova/exec rejects and the facade says ChannelError. The signals helpers sit next to the contract methods but are not bridge
// methods (see signals.js): they only call `collectSignalsSnapshot` and `sign` of this same facade.
'use strict';
const exec = require('cordova/exec');
const { createSentomaru, fromExec, SentomaruError } = require('./bridge');
const signals = require('./signals');

const sdk = createSentomaru(fromExec(exec), 'cordova');
module.exports = sdk;
module.exports.SentomaruError = SentomaruError;
module.exports.SIGNALS_HEADER_NAME = signals.SIGNALS_HEADER_NAME;
module.exports.buildSignalsHeader = signals.buildSignalsHeader;
module.exports.mergeSignalsOptional = signals.mergeSignalsOptional;
module.exports.signalsHeader = (options) => signals.signalsHeader(sdk, options);
module.exports.signRequestWithSignals = (request, options) => signals.signRequestWithSignals(sdk, request, options);
