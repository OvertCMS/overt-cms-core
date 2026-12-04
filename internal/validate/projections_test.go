package validate

import (
	"strings"
	"testing"
)

func TestProjectHTML(t *testing.T) {
	t.Run("empty html returns zero projection", func(t *testing.T) {
		p := ProjectHTML("")
		if p.PlainText != "" || p.WordCount != 0 || p.ReadingTimeMinutes != 0 || len(p.Headings) != 0 {
			t.Fatalf("unexpected non-zero projection: %+v", p)
		}
	})

	t.Run("block separation and cms-block excluded from prose word count", func(t *testing.T) {
		htmlStr := `<h2>Overview</h2><p>Hello <strong>world</strong>!</p><cms-block type="cta" data-props='{"label":"Ignored words inside component"}'></cms-block><p>Second paragraph.</p>`
		p := ProjectHTML(htmlStr)
		wantPlain := "Overview\nHello world!\nSecond paragraph."
		if p.PlainText != wantPlain {
			t.Fatalf("PlainText = %q, want %q", p.PlainText, wantPlain)
		}
		if p.WordCount != 5 {
			t.Fatalf("WordCount = %d, want 5", p.WordCount)
		}
		if p.ReadingTimeMinutes != 1 {
			t.Fatalf("ReadingTimeMinutes = %d, want 1", p.ReadingTimeMinutes)
		}
	})

	t.Run("CJK Chinese Japanese Korean and mixed English word counts", func(t *testing.T) {
		cases := []struct {
			name string
			html string
			want int
		}{
			{name: "chinese 4 chars", html: `<p>你好世界</p>`, want: 4},
			{name: "japanese kana and kanji", html: `<p>日本語テスト</p>`, want: 6},
			{name: "korean spaced words", html: `<p>안녕하세요 세계</p>`, want: 2},
			{name: "mixed english and chinese", html: `<p>Hello 世界 from OvertCMS!</p>`, want: 5},
			{name: "contraction and hyphenated word", html: `<p>It's well-known.</p>`, want: 2},
		}
		for _, tc := range cases {
			p := ProjectHTML(tc.html)
			if p.WordCount != tc.want {
				t.Errorf("%s: WordCount = %d, want %d (plain=%q)", tc.name, p.WordCount, tc.want, p.PlainText)
			}
		}
	})

	t.Run("duplicate heading ID deduplication and diacritics", func(t *testing.T) {
		htmlStr := `<h1>Overview</h1><h2>Café Setup</h2><h2>Overview</h2><h3>Overview</h3><h2>Overview 2</h2>`
		p := ProjectHTML(htmlStr)
		if len(p.Headings) != 5 {
			t.Fatalf("expected 5 headings, got %d: %+v", len(p.Headings), p.Headings)
		}
		wantIDs := []string{"overview", "cafe-setup", "overview-2", "overview-3", "overview-2-2"}
		wantLevels := []int{1, 2, 2, 3, 2}
		for i := range wantIDs {
			if p.Headings[i].ID != wantIDs[i] || p.Headings[i].Level != wantLevels[i] {
				t.Errorf("heading[%d] = %+v, want level=%d id=%q", i, p.Headings[i], wantLevels[i], wantIDs[i])
			}
		}
	})

	t.Run("iframe, audio, and video fallback subtrees excluded from plain text and word count", func(t *testing.T) {
		p := ProjectHTML(`<p>Hello world</p><iframe src="https://www.youtube.com/embed/1">hidden fallback words</iframe><audio controls>audio fallback text</audio><video controls>video fallback text</video>`)
		if p.PlainText != "Hello world" || p.WordCount != 2 {
			t.Fatalf("expected iframe/audio/video excluded, got plain=%q words=%d", p.PlainText, p.WordCount)
		}
	})

	t.Run("pre block preserves indentation and internal whitespace", func(t *testing.T) {
		p := ProjectHTML("<p>Intro</p><pre><code>func main() {\n    fmt.Println(\"hi\")\n}</code></pre><p>End</p>")
		want := "Intro\nfunc main() {\n    fmt.Println(\"hi\")\n}\nEnd"
		if p.PlainText != want {
			t.Fatalf("PlainText = %q, want %q", p.PlainText, want)
		}
	})

	t.Run("reading time boundaries", func(t *testing.T) {
		makeWords := func(n int) string {
			return "<p>" + strings.Repeat("word ", n) + "</p>"
		}
		tests := []struct {
			words int
			want  int
		}{
			{words: 0, want: 0},
			{words: 1, want: 1},
			{words: 225, want: 1},
			{words: 226, want: 2},
			{words: 450, want: 2},
			{words: 451, want: 3},
		}
		for _, tc := range tests {
			p := ProjectHTML(makeWords(tc.words))
			if p.WordCount != tc.words || p.ReadingTimeMinutes != tc.want {
				t.Errorf("words=%d: got count=%d mins=%d, want mins=%d", tc.words, p.WordCount, p.ReadingTimeMinutes, tc.want)
			}
		}
	})
}
