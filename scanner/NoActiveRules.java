import java.io.File;
import java.lang.reflect.Modifier;
import java.net.URL;
import java.net.URLClassLoader;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.jar.JarFile;

/** Fails when any jar or add-on holds a rule the active scanner could run. */
public class NoActiveRules {
  public static void main(String[] args) throws Exception {
    List<File> jars = new ArrayList<>();
    collect(new File(args[0]), jars);
    List<URL> urls = new ArrayList<>();
    for (File jar : jars) urls.add(jar.toURI().toURL());
    URLClassLoader loader = new URLClassLoader(urls.toArray(new URL[0]));
    Class<?> rule = loader.loadClass("org.parosproxy.paros.core.scanner.Plugin");
    int seen = 0;
    List<String> found = new ArrayList<>();
    for (File file : jars) {
      try (JarFile jar = new JarFile(file)) {
        for (var entry : Collections.list(jar.entries())) {
          String name = entry.getName();
          if (!name.endsWith(".class") || !(name.startsWith("org/zaproxy/") || name.startsWith("org/parosproxy/"))) continue;
          String type = name.substring(0, name.length() - 6).replace('/', '.');
          Class<?> loaded;
          try {
            loaded = Class.forName(type, false, loader);
          } catch (Throwable e) {
            continue;
          }
          seen++;
          if (rule.isAssignableFrom(loaded) && !loaded.isInterface() && !Modifier.isAbstract(loaded.getModifiers())) found.add(type);
        }
      }
    }
    System.out.println(seen + " classes looked at, active scan rules: " + found);
    if (seen < 1000 || !found.isEmpty()) System.exit(1);
  }

  private static void collect(File file, List<File> jars) {
    if (file.isDirectory()) {
      for (File child : file.listFiles()) collect(child, jars);
    } else if (file.getName().endsWith(".jar") || file.getName().endsWith(".zap")) {
      jars.add(file);
    }
  }
}
