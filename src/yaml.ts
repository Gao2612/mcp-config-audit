import { Composer, type Document, isAlias, isCollection, Lexer, type Node, Parser, visit } from "yaml";

/**
 * How deep a document may be nested. Nobody writes more by hand, and both the library and what reads its result call
 * themselves once for each level: where the stack ends there, Node itself can stop, and the whole audit with it.
 */
export const MAX_DEPTH = 200;

/** The documents of a text, like `parseAllDocuments`. Text that is nested too deeply is given up where that shows. */
export function readDocuments(text: string): Document.Parsed[] {
  return [...new Composer({ uniqueKeys: false, logLevel: "silent" }).compose(tokens(text))] as Document.Parsed[];
}

/** The first document as plain data, like `parse`. */
export function readPlain(text: string): unknown {
  const doc = readDocuments(text)[0];
  if (!doc) return null;
  visit(doc, {
    Map: (_, map) => {
      // As text, such a key would hold all that is in it, once more at every level.
      if (map.items.some((p) => isCollection(p.key))) throw new Error("a key that is no text");
    }
  });
  return doc.toJS({ maxAliasCount: 100 });
}

/** What may stand between documents. Everything else there is a mistake, and keeping each one costs more than reading. */
const BETWEEN = new Set(["document", "doc-end", "directive", "comment", "space", "newline", "byte-order-mark"]);
const MAX_MISTAKES = 20_000;

function* tokens(text: string): ReturnType<Parser["parse"]> {
  const parser = new Parser();
  let mistakes = 0;
  for (const lexeme of new Lexer().lex(text)) {
    for (const token of parser.next(lexeme)) {
      if (!BETWEEN.has(token.type) && ++mistakes > MAX_MISTAKES) throw new Error("not valid YAML, with more mistakes than are looked at");
      yield token;
    }
    // The document itself and a value that is not finished are on it too.
    if (parser.stack.length > MAX_DEPTH + 2) throw new RangeError("nested too deeply");
  }
  yield* parser.end();
}

/** What a key is called. One that is a list or an object, as in `{{ .Values.name }}: 1`, goes by how it is written. */
export function nameOf(key: unknown, text: string): string {
  if (!isCollection(key)) return String(key);
  const [from, to] = key.range ?? [0, 0];
  return text.slice(from, Math.min(to, from + 200));
}

/** What each alias stands for. The library looks through the whole document for every single one. */
export function aliases(doc: Document.Parsed): Map<Node, Node> {
  const out = new Map<Node, Node>();
  const anchors = new Map<string, Node>();
  visit(doc, {
    Node: (_, node) => {
      const n = node as Node;
      if (isAlias(n)) {
        const target = anchors.get(n.source);
        if (target) out.set(n, target);
      } else if ("anchor" in n && n.anchor) anchors.set(n.anchor as string, n);
    }
  });
  return out;
}

