# D-22d: the Unity player calls SentomaruTextBridge by name through AndroidJavaObject (constructor and `call`), which
# R8/ProGuard cannot see. Keep the class and its public members.
-keep class br.com.ebees.sentomaru.hybrid.SentomaruTextBridge { public *; }
