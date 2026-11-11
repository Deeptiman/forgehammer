pub struct BoxPrinter {
    inner_width: usize,
}

impl BoxPrinter {
    pub fn new(inner_width: usize) -> Self {
        Self { inner_width }
    }

    pub fn header(&self, title: &str) {
        println!("┌{}┐", "─".repeat(self.inner_width + 2));
        println!("│ {:^width$} │", title, width = self.inner_width);
        println!("├{}┤", "─".repeat(self.inner_width + 2));
    }

    pub fn divider(&self) {
        println!("├{}┤", "─".repeat(self.inner_width + 2));
    }

    pub fn footer(&self) {
        println!("└{}┘", "─".repeat(self.inner_width + 2));
    }

    pub fn row(&self, key: &str, val: &str) {
        let content = format!("{:<28} : {}", key, val);
        println!("│ {:<width$} │", content, width = self.inner_width);
    }

    pub fn table_header(&self, title: &str, cols: &[(&str, usize)]) {
        println!("┌{}┐", "─".repeat(self.inner_width + 2));
        println!("│ {:^width$} │", title, width = self.inner_width);

        let div_parts: Vec<String> = cols.iter().map(|(_, w)| "─".repeat(*w + 2)).collect();
        println!("├{}┤", div_parts.join("┬"));

        let title_parts: Vec<String> = cols
            .iter()
            .map(|(name, w)| format!(" {:<width$} ", name, width = *w))
            .collect();
        println!("│{}│", title_parts.join("│"));

        println!("├{}┤", div_parts.join("┼"));
    }

    pub fn table_row(&self, cells: &[(&str, usize)]) {
        let row_parts: Vec<String> = cells
            .iter()
            .map(|(val, w)| format!(" {:<width$} ", val, width = *w))
            .collect();
        println!("│{}│", row_parts.join("│"));
    }

    pub fn table_ellipsis(&self, cols: &[(&str, usize)]) {
        let ellipsis_parts: Vec<String> = cols
            .iter()
            .map(|(_, w)| format!(" {:<width$} ", "...", width = *w))
            .collect();
        println!("│{}│", ellipsis_parts.join("│"));
    }

    pub fn table_footer(&self, cols: &[(&str, usize)]) {
        let div_parts: Vec<String> = cols.iter().map(|(_, w)| "─".repeat(*w + 2)).collect();
        println!("└{}┘\n", div_parts.join("┴"));
    }
}
