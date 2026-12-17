import java.lang.reflect.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

// Dumps the public API of Ghidra classes as JSON for generate.js: starting
// from root classes, every ghidra.* class their members mention, up to a
// depth. Run with Ghidra's jars on the class path:
//   java -cp <jars> Reflect.java <out.json> <depth> <root class>...
public class Reflect {
  static final Map<String, Integer> depthOf = new LinkedHashMap<>();
  static final Deque<String> queue = new ArrayDeque<>();
  static final Map<String, String> json = new LinkedHashMap<>();
  static int maxDepth;

  public static void main(String[] args) throws Exception {
    Path out = Paths.get(args[0]);
    maxDepth = Integer.parseInt(args[1]);
    for (int i = 2; i < args.length; i++) {
      enqueue(args[i], 0);
    }
    ClassLoader loader = Reflect.class.getClassLoader();
    while (!queue.isEmpty()) {
      String name = queue.removeFirst();
      int depth = depthOf.get(name);
      try {
        Class<?> c = Class.forName(name, false, loader);
        json.put(name, describe(c, depth));
      }
      catch (Throwable e) {
        System.err.println("skipped " + name + ": " + e);
      }
    }
    StringBuilder sb = new StringBuilder("{\n");
    int n = 0;
    for (Map.Entry<String, String> entry : json.entrySet()) {
      if (n++ > 0) sb.append(",\n");
      sb.append(str(entry.getKey())).append(": ").append(entry.getValue());
    }
    sb.append("\n}\n");
    Files.write(out, sb.toString().getBytes(StandardCharsets.UTF_8));
    System.err.println("classes: " + json.size());
  }

  static void enqueue(String name, int depth) {
    if (depthOf.containsKey(name)) return;
    if (depth > maxDepth) return;
    depthOf.put(name, depth);
    queue.addLast(name);
  }

  static void mention(Type type, int depth) {
    if (type instanceof Class) {
      Class<?> c = (Class<?>) type;
      while (c.isArray()) c = c.getComponentType();
      if (!c.isPrimitive() && c.getName().startsWith("ghidra.") && Modifier.isPublic(c.getModifiers())) {
        enqueue(c.getName(), depth + 1);
      }
    }
    else if (type instanceof ParameterizedType) {
      ParameterizedType p = (ParameterizedType) type;
      mention(p.getRawType(), depth);
      for (Type arg : p.getActualTypeArguments()) mention(arg, depth);
    }
    else if (type instanceof GenericArrayType) {
      mention(((GenericArrayType) type).getGenericComponentType(), depth);
    }
    else if (type instanceof WildcardType) {
      for (Type bound : ((WildcardType) type).getUpperBounds()) mention(bound, depth);
    }
  }

  static String describe(Class<?> c, int depth) {
    List<String> methods = new ArrayList<>();
    for (Method m : c.getMethods()) {
      if (m.isSynthetic() || m.isBridge()) continue;
      if (m.getDeclaringClass() == Object.class && !m.getName().equals("toString")) continue;
      Type[] params = m.getGenericParameterTypes();
      Type ret = m.getGenericReturnType();
      mention(ret, depth);
      for (Type p : params) mention(p, depth);
      methods.add(obj(
        "name", str(m.getName()),
        "static", String.valueOf(Modifier.isStatic(m.getModifiers())),
        "varargs", String.valueOf(m.isVarArgs()),
        "declaring", str(m.getDeclaringClass().getName()),
        "typeParams", typeVars(m.getTypeParameters()),
        "params", types(params),
        "ret", type(ret)));
    }
    List<String> fields = new ArrayList<>();
    for (Field f : c.getFields()) {
      if (f.isSynthetic()) continue;
      mention(f.getGenericType(), depth);
      fields.add(obj(
        "name", str(f.getName()),
        "static", String.valueOf(Modifier.isStatic(f.getModifiers())),
        "final", String.valueOf(Modifier.isFinal(f.getModifiers())),
        "declaring", str(f.getDeclaringClass().getName()),
        "type", type(f.getGenericType())));
    }
    List<String> ctors = new ArrayList<>();
    boolean instantiable = !c.isInterface() && !Modifier.isAbstract(c.getModifiers()) && !c.isEnum();
    if (instantiable) {
      for (Constructor<?> k : c.getConstructors()) {
        if (k.isSynthetic()) continue;
        Type[] params = k.getGenericParameterTypes();
        for (Type p : params) mention(p, depth);
        ctors.add(obj("varargs", String.valueOf(k.isVarArgs()), "params", types(params)));
      }
    }
    List<String> constants = new ArrayList<>();
    if (c.isEnum()) {
      for (Object constant : c.getEnumConstants() == null ? new Object[0] : c.getEnumConstants()) {
        constants.add(str(((Enum<?>) constant).name()));
      }
    }
    Type iterated = elementOf(c, Iterator.class);
    Type iterable = elementOf(c, Iterable.class);
    return obj(
      "kind", str(c.isEnum() ? "enum" : c.isInterface() ? "interface" : "class"),
      "typeParams", typeVars(c.getTypeParameters()),
      "iterator", iterated == null ? "null" : type(iterated),
      "iterable", iterable == null ? "null" : type(iterable),
      "methods", "[" + String.join(",", methods) + "]",
      "fields", "[" + String.join(",", fields) + "]",
      "constructors", "[" + String.join(",", ctors) + "]",
      "enumConstants", "[" + String.join(",", constants) + "]");
  }

  // The element type T when c implements target<T> (Iterator or Iterable),
  // following the supertypes and substituting type arguments on the way.
  static Type elementOf(Class<?> c, Class<?> target) {
    if (!target.isAssignableFrom(c)) return null;
    Type found = search(c, target, new HashMap<>());
    return found == null ? Object.class : found;
  }

  static Type search(Type type, Class<?> target, Map<TypeVariable<?>, Type> bindings) {
    Class<?> raw;
    Map<TypeVariable<?>, Type> here = new HashMap<>(bindings);
    if (type instanceof ParameterizedType) {
      ParameterizedType p = (ParameterizedType) type;
      raw = (Class<?>) p.getRawType();
      TypeVariable<?>[] vars = raw.getTypeParameters();
      Type[] args = p.getActualTypeArguments();
      for (int i = 0; i < vars.length && i < args.length; i++) {
        here.put(vars[i], resolve(args[i], bindings));
      }
    }
    else if (type instanceof Class) {
      raw = (Class<?>) type;
    }
    else {
      return null;
    }
    if (raw == target) {
      TypeVariable<?>[] vars = raw.getTypeParameters();
      return vars.length == 0 ? null : here.getOrDefault(vars[0], Object.class);
    }
    List<Type> supers = new ArrayList<>(Arrays.asList(raw.getGenericInterfaces()));
    if (raw.getGenericSuperclass() != null) supers.add(raw.getGenericSuperclass());
    for (Type s : supers) {
      Type found = search(s, target, here);
      if (found != null) return found;
    }
    return null;
  }

  static Type resolve(Type t, Map<TypeVariable<?>, Type> bindings) {
    if (t instanceof TypeVariable && bindings.containsKey(t)) return bindings.get(t);
    return t;
  }

  static String typeVars(TypeVariable<?>[] vars) {
    List<String> out = new ArrayList<>();
    for (TypeVariable<?> v : vars) out.add(str(v.getName()));
    return "[" + String.join(",", out) + "]";
  }

  static String types(Type[] types) {
    List<String> out = new ArrayList<>();
    for (Type t : types) out.add(type(t));
    return "[" + String.join(",", out) + "]";
  }

  static String type(Type t) {
    if (t instanceof Class) {
      Class<?> c = (Class<?>) t;
      if (c.isArray()) return obj("t", str("a"), "e", type(c.getComponentType()));
      if (c.isPrimitive()) return obj("t", str("p"), "n", str(c.getName()));
      return obj("t", str("c"), "n", str(c.getName()), "a", "[]");
    }
    if (t instanceof ParameterizedType) {
      ParameterizedType p = (ParameterizedType) t;
      return obj("t", str("c"), "n", str(((Class<?>) p.getRawType()).getName()), "a", types(p.getActualTypeArguments()));
    }
    if (t instanceof GenericArrayType) {
      return obj("t", str("a"), "e", type(((GenericArrayType) t).getGenericComponentType()));
    }
    if (t instanceof TypeVariable) {
      return obj("t", str("v"), "n", str(((TypeVariable<?>) t).getName()));
    }
    if (t instanceof WildcardType) {
      Type[] upper = ((WildcardType) t).getUpperBounds();
      return obj("t", str("w"), "b", upper.length == 0 || upper[0] == Object.class ? "null" : type(upper[0]));
    }
    return obj("t", str("c"), "n", str("java.lang.Object"), "a", "[]");
  }

  static String obj(String... pairs) {
    StringBuilder sb = new StringBuilder("{");
    for (int i = 0; i < pairs.length; i += 2) {
      if (i > 0) sb.append(",");
      sb.append(str(pairs[i])).append(":").append(pairs[i + 1]);
    }
    return sb.append("}").toString();
  }

  static String str(String s) {
    StringBuilder sb = new StringBuilder("\"");
    for (char ch : s.toCharArray()) {
      if (ch == '"' || ch == '\\') sb.append('\\').append(ch);
      else if (ch < 0x20) sb.append(String.format("\\u%04x", (int) ch));
      else sb.append(ch);
    }
    return sb.append('"').toString();
  }
}
