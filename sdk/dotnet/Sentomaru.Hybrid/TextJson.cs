using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace Sentomaru.Hybrid
{
    /// <summary>
    /// The same conversions as the Kotlin `TextBridgeJson` (`sdk/hybrid-core/.../TextBridge.kt`), from this side: an arguments map into
    /// JSON object text, and a reply's JSON text back into the plain CLR shapes (Dictionary/List/string/bool/long/double/null)
    /// <see cref="BridgeEnvelope"/> already knows how to decode. Hand-written on purpose: netstandard2.1 / Unity has no System.Text.Json,
    /// and the channel only ever carries what `contracts/sdk/hybrid-bridge-v1.json` puts on it. Shared by the MAUI and Unity adapters.
    /// </summary>
    public static class TextJson
    {
        public static string Write(IReadOnlyDictionary<string, object?> value)
        {
            var sb = new StringBuilder();
            WriteValue(sb, value);
            return sb.ToString();
        }

        private static void WriteValue(StringBuilder sb, object? value)
        {
            switch (value)
            {
                case null: sb.Append("null"); break;
                case string s: WriteString(sb, s); break;
                case bool b: sb.Append(b ? "true" : "false"); break;
                case int i: sb.Append(i.ToString(CultureInfo.InvariantCulture)); break;
                case long l: sb.Append(l.ToString(CultureInfo.InvariantCulture)); break;
                case double d:
                    if (double.IsNaN(d) || double.IsInfinity(d)) throw new ArgumentException("TextJson.Write: non-finite number");
                    sb.Append(d.ToString("R", CultureInfo.InvariantCulture));
                    break;
                case IDictionary dict:
                    sb.Append('{');
                    var firstEntry = true;
                    foreach (DictionaryEntry entry in dict)
                    {
                        if (!firstEntry) sb.Append(',');
                        firstEntry = false;
                        WriteString(sb, (string)entry.Key);
                        sb.Append(':');
                        WriteValue(sb, entry.Value);
                    }
                    sb.Append('}');
                    break;
                case IReadOnlyDictionary<string, object?> map:
                    sb.Append('{');
                    var firstPair = true;
                    foreach (var pair in map)
                    {
                        if (!firstPair) sb.Append(',');
                        firstPair = false;
                        WriteString(sb, pair.Key);
                        sb.Append(':');
                        WriteValue(sb, pair.Value);
                    }
                    sb.Append('}');
                    break;
                case IReadOnlyDictionary<string, string> strings:
                    sb.Append('{');
                    var firstString = true;
                    foreach (var pair in strings)
                    {
                        if (!firstString) sb.Append(',');
                        firstString = false;
                        WriteString(sb, pair.Key);
                        sb.Append(':');
                        WriteString(sb, pair.Value);
                    }
                    sb.Append('}');
                    break;
                case IEnumerable list:
                    sb.Append('[');
                    var firstItem = true;
                    foreach (var item in list)
                    {
                        if (!firstItem) sb.Append(',');
                        firstItem = false;
                        WriteValue(sb, item);
                    }
                    sb.Append(']');
                    break;
                default:
                    throw new ArgumentException("TextJson.Write: unsupported value type " + value.GetType());
            }
        }

        private static void WriteString(StringBuilder sb, string s)
        {
            sb.Append('"');
            foreach (var c in s)
            {
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    default:
                        if (c < 0x20) sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                        else sb.Append(c);
                        break;
                }
            }
            sb.Append('"');
        }

        /// <summary>A JSON object/array/scalar text into the matching plain CLR shape. Throws <see cref="FormatException"/> on text that is
        /// not valid JSON; the facade's catch-all turns that into a <c>ChannelError</c>, like any other unexpected native reply.</summary>
        public static object? Read(string json)
        {
            if (json is null) throw new ArgumentNullException(nameof(json));
            var p = new Parser(json);
            p.SkipWhitespace();
            var value = p.ReadValue(0);
            p.SkipWhitespace();
            if (!p.AtEnd) throw p.Fail("trailing characters");
            return value;
        }

        private sealed class Parser
        {
            private const int MaxDepth = 64;
            private readonly string _s;
            private int _i;
            public Parser(string s) { _s = s; }
            public bool AtEnd => _i >= _s.Length;
            public FormatException Fail(string why) => new FormatException("TextJson.Read: " + why + " at " + _i);

            public void SkipWhitespace()
            {
                while (_i < _s.Length && (_s[_i] == ' ' || _s[_i] == '\t' || _s[_i] == '\n' || _s[_i] == '\r')) _i++;
            }

            public object? ReadValue(int depth)
            {
                if (depth > MaxDepth) throw Fail("nesting too deep");
                if (AtEnd) throw Fail("unexpected end");
                switch (_s[_i])
                {
                    case '{': return ReadObject(depth);
                    case '[': return ReadArray(depth);
                    case '"': return ReadString();
                    case 't': Expect("true"); return true;
                    case 'f': Expect("false"); return false;
                    case 'n': Expect("null"); return null;
                    default: return ReadNumber();
                }
            }

            private void Expect(string literal)
            {
                if (string.CompareOrdinal(_s, _i, literal, 0, literal.Length) != 0) throw Fail("bad literal");
                _i += literal.Length;
            }

            private Dictionary<string, object?> ReadObject(int depth)
            {
                var map = new Dictionary<string, object?>();
                _i++;
                SkipWhitespace();
                if (!AtEnd && _s[_i] == '}') { _i++; return map; }
                while (true)
                {
                    SkipWhitespace();
                    if (AtEnd || _s[_i] != '"') throw Fail("object key expected");
                    var key = ReadString();
                    SkipWhitespace();
                    if (AtEnd || _s[_i] != ':') throw Fail("':' expected");
                    _i++;
                    SkipWhitespace();
                    map[key] = ReadValue(depth + 1);
                    SkipWhitespace();
                    if (AtEnd) throw Fail("unexpected end");
                    if (_s[_i] == ',') { _i++; continue; }
                    if (_s[_i] == '}') { _i++; return map; }
                    throw Fail("',' or '}' expected");
                }
            }

            private List<object?> ReadArray(int depth)
            {
                var list = new List<object?>();
                _i++;
                SkipWhitespace();
                if (!AtEnd && _s[_i] == ']') { _i++; return list; }
                while (true)
                {
                    SkipWhitespace();
                    list.Add(ReadValue(depth + 1));
                    SkipWhitespace();
                    if (AtEnd) throw Fail("unexpected end");
                    if (_s[_i] == ',') { _i++; continue; }
                    if (_s[_i] == ']') { _i++; return list; }
                    throw Fail("',' or ']' expected");
                }
            }

            private string ReadString()
            {
                var sb = new StringBuilder();
                _i++; // opening quote
                while (true)
                {
                    if (AtEnd) throw Fail("unterminated string");
                    var c = _s[_i++];
                    if (c == '"') return sb.ToString();
                    if (c < 0x20) throw Fail("control character in string");
                    if (c != '\\') { sb.Append(c); continue; }
                    if (AtEnd) throw Fail("unterminated escape");
                    var e = _s[_i++];
                    switch (e)
                    {
                        case '"': sb.Append('"'); break;
                        case '\\': sb.Append('\\'); break;
                        case '/': sb.Append('/'); break;
                        case 'b': sb.Append('\b'); break;
                        case 'f': sb.Append('\f'); break;
                        case 'n': sb.Append('\n'); break;
                        case 'r': sb.Append('\r'); break;
                        case 't': sb.Append('\t'); break;
                        case 'u':
                            if (_i + 4 > _s.Length) throw Fail("short \\u escape");
                            if (!int.TryParse(_s.Substring(_i, 4), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var code)) throw Fail("bad \\u escape");
                            sb.Append((char)code);
                            _i += 4;
                            break;
                        default: throw Fail("bad escape");
                    }
                }
            }

            private object ReadNumber()
            {
                var start = _i;
                if (_i < _s.Length && _s[_i] == '-') _i++;
                var digits = 0;
                var integral = true;
                while (_i < _s.Length)
                {
                    var c = _s[_i];
                    if (c >= '0' && c <= '9') digits++;
                    else if (c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-') integral = false;
                    else break;
                    _i++;
                }
                if (digits == 0) throw Fail("value expected");
                var text = _s.Substring(start, _i - start);
                if (integral && long.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var l)) return l;
                if (double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out var d)) return d;
                throw Fail("bad number");
            }
        }
    }
}
