enum TableRow {
    Cells(Vec<String>),
    Divider,
}

pub struct BoxTable {
    title: String,
    headers: Vec<String>,
    rows: Vec<TableRow>,
}

impl BoxTable {
    pub fn new<I, S>(title: &str, headers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            title: title.to_string(),
            headers: headers.into_iter().map(Into::into).collect(),
            rows: Vec::new(),
        }
    }

    pub fn add_row<I, S>(&mut self, row: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.rows
            .push(TableRow::Cells(row.into_iter().map(Into::into).collect()));
    }

    pub fn add_divider(&mut self) {
        self.rows.push(TableRow::Divider);
    }

    pub fn render(&self) {
        if self.headers.is_empty() {
            return;
        }

        let col_widths = self.compute_col_widths();
        let inner_width = self.compute_inner_width(&col_widths);

        self.print_title(inner_width);
        Self::print_divider(&col_widths, '├', '┬', '┤');
        Self::print_row(&self.headers, &col_widths);
        Self::print_divider(&col_widths, '├', '┼', '┤');

        for row in &self.rows {
            match row {
                TableRow::Cells(cells) => Self::print_row(cells, &col_widths),
                TableRow::Divider => Self::print_divider(&col_widths, '├', '┼', '┤'),
            }
        }

        Self::print_divider(&col_widths, '└', '┴', '┘');
    }

    fn compute_col_widths(&self) -> Vec<usize> {
        let num_cols = self.headers.len();
        let mut widths: Vec<usize> = self.headers.iter().map(|h| Self::visible_len(h)).collect();

        for row in &self.rows {
            if let TableRow::Cells(cells) = row {
                for (idx, cell) in cells.iter().take(num_cols).enumerate() {
                    widths[idx] = widths[idx].max(Self::visible_len(cell));
                }
            }
        }

        // Add 1 space of left and right padding per column
        for w in &mut widths {
            *w += 2;
        }

        // Expand columns evenly if title is wider than total table width
        let min_title_width = Self::visible_len(&self.title) + 2;
        let current_inner = self.compute_inner_width(&widths);
        if current_inner < min_title_width {
            let mut extra = min_title_width - current_inner;
            let mut idx = 0;
            while extra > 0 {
                widths[idx % num_cols] += 1;
                extra -= 1;
                idx += 1;
            }
        }

        widths
    }

    fn compute_inner_width(&self, col_widths: &[usize]) -> usize {
        let separators = col_widths.len().saturating_sub(1);
        col_widths.iter().sum::<usize>() + separators
    }

    fn print_title(&self, inner_width: usize) {
        println!("┌{}┐", "─".repeat(inner_width));
        let title_len = Self::visible_len(&self.title);
        let left_pad = (inner_width - title_len) / 2;
        let right_pad = inner_width - title_len - left_pad;
        println!("│{}{}{}│", " ".repeat(left_pad), self.title, " ".repeat(right_pad));
    }

    fn print_divider(col_widths: &[usize], left: char, mid: char, right: char) {
        let segments: Vec<String> = col_widths.iter().map(|&w| "─".repeat(w)).collect();
        println!("{}{}{}", left, segments.join(&mid.to_string()), right);
    }

    fn print_row(cells: &[String], col_widths: &[usize]) {
        let mut line = String::from("│");
        for (idx, &width) in col_widths.iter().enumerate() {
            let text = cells.get(idx).map(String::as_str).unwrap_or("");
            let content_width = width - 2;
            let pad = content_width.saturating_sub(Self::visible_len(text));
            line.push(' ');
            line.push_str(text);
            line.push_str(&" ".repeat(pad + 1));
            line.push('│');
        }
        println!("{}", line);
    }

    fn visible_len(s: &str) -> usize {
        let mut len = 0;
        let mut in_escape = false;
        for ch in s.chars() {
            if ch == '\x1b' {
                in_escape = true;
            } else if in_escape {
                if ch.is_ascii_alphabetic() {
                    in_escape = false;
                }
            } else {
                len += 1;
            }
        }
        len
    }
}
