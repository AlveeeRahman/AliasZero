import { Theme } from "@astryxdesign/core/theme";
import { themes, defaultThemeSlug } from "./astryx-themes";
import ContactFormPage from "./pages/contact-form";

export default function App({ endpoint, fetcher }: { endpoint?: string; fetcher?: typeof fetch }) {
  return (
    <Theme theme={themes[defaultThemeSlug]}>
      <ContactFormPage endpoint={endpoint} fetcher={fetcher} />
    </Theme>
  );
}
