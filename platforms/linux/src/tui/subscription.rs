use crossterm::event::{KeyCode, KeyEvent};
use hop_core::subscription::Status;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::widgets::{Block, Borders, Paragraph};

use crate::subscription::{Action, Reply, Service, Target, report_with_servers};

use super::{TextInput, UiCommand, apply_text_input_key, render_input_row};

pub(super) struct SubscriptionUi {
    status: Option<Status>,
    target: Target,
    selected: usize,
    scroll: u16,
    pub(super) path: Option<TextInput>,
    pub(super) busy: bool,
    message: Option<(String, Color)>,
}

impl Default for SubscriptionUi {
    fn default() -> Self {
        Self {
            status: None,
            target: Target::All,
            selected: 0,
            scroll: 0,
            path: None,
            busy: false,
            message: None,
        }
    }
}

impl SubscriptionUi {
    pub(super) fn request(&mut self, action: Action) -> UiCommand {
        self.busy = true;
        self.message = None;
        UiCommand::Subscription(action)
    }

    pub(super) fn receive(&mut self, result: Result<Reply, String>, checking: bool) {
        self.busy = false;
        match result {
            Ok(reply) => {
                self.message = if checking {
                    Some(("Проверка запущена. [r] обновит отчёт.".into(), Color::Green))
                } else {
                    reply
                        .imported
                        .map(|count| (format!("Серверов в подписке: {count}"), Color::Green))
                };
                self.status = Some(reply.status);
                self.select_target(self.target);
            }
            Err(error) => self.message = Some((error, Color::Red)),
        }
    }

    fn select_target(&mut self, target: Target) {
        self.target = target;
        let Some(status) = &self.status else { return };
        let choice = match target {
            Target::Service(service) => service.choice(&status.choices),
            Target::All
                if status.choices.claude == status.choices.codex
                    && status.choices.claude == status.choices.antigravity =>
            {
                &status.choices.claude
            }
            Target::All => "off",
        };
        self.selected = match choice {
            "auto" => 1,
            "off" => 0,
            n => n.parse::<usize>().unwrap_or(0).saturating_add(1),
        };
        self.selected = self.selected.min(self.max_selected());
    }

    fn max_selected(&self) -> usize {
        self.status.as_ref().map_or(0, |status| {
            if status.servers.is_empty() {
                0
            } else {
                1 + status.servers.len()
            }
        })
    }

    pub(super) fn key(&mut self, key: KeyEvent) -> Option<UiCommand> {
        if let Some(path) = &mut self.path {
            if key.code == KeyCode::Esc {
                self.path = None;
            } else if key.code == KeyCode::Enter {
                let path = path.value.trim().to_owned();
                if path.is_empty() || path.contains("://") {
                    self.message = Some(("Укажите путь к файлу подписки".into(), Color::Red));
                } else {
                    self.path = None;
                    self.busy = true;
                    self.message = None;
                    return Some(UiCommand::ImportSubscription(path));
                }
            } else {
                apply_text_input_key(path, key);
            }
            return None;
        }
        match key.code {
            KeyCode::Up => self.scroll = self.scroll.saturating_sub(1),
            KeyCode::Down => self.scroll = self.scroll.saturating_add(1),
            _ if self.busy => {}
            KeyCode::Char('i') => {
                self.path = Some(TextInput::default());
                self.message = None;
            }
            KeyCode::Char('r') => return Some(self.request(Action::Status)),
            KeyCode::Char('c') => return Some(self.request(Action::Check)),
            KeyCode::Char('u') if self.status.as_ref().is_some_and(|s| s.can_refresh) => {
                return Some(self.request(Action::Refresh));
            }
            KeyCode::Char('0') => self.select_target(Target::All),
            KeyCode::Char('1') => self.select_target(Target::Service(Service::Claude)),
            KeyCode::Char('2') => self.select_target(Target::Service(Service::Codex)),
            KeyCode::Char('3') => self.select_target(Target::Service(Service::Antigravity)),
            KeyCode::Left => self.selected = self.selected.saturating_sub(1),
            KeyCode::Right => {
                self.selected = self.selected.saturating_add(1).min(self.max_selected())
            }
            KeyCode::Enter if self.status.is_some() => {
                let route = match self.selected {
                    0 => "off".to_owned(),
                    1 => "auto".to_owned(),
                    n => (n - 1).to_string(),
                };
                return Some(self.request(Action::Set {
                    target: self.target,
                    route,
                }));
            }
            _ => {}
        }
        None
    }

    pub(super) fn render(&mut self, frame: &mut Frame, area: Rect) {
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray))
            .title(" Подписка ");
        let inner = block.inner(area);
        frame.render_widget(block, area);
        let [routes, report_area, input, hints] = Layout::vertical([
            Constraint::Length(5),
            Constraint::Min(1),
            Constraint::Length(1),
            Constraint::Length(2),
        ])
        .areas(inner);

        if let Some(status) = &self.status {
            let mut lines = Vec::new();
            for (index, service) in Service::ALL.into_iter().enumerate() {
                lines.push(format!(
                    "[{}] {} — {}",
                    index + 1,
                    service.label(),
                    route_label(service.choice(&status.choices))
                ));
            }
            let target = match self.target {
                Target::All => "Все сервисы",
                Target::Service(service) => service.label(),
            };
            let route = match self.selected {
                0 => route_label("off").to_owned(),
                1 => route_label("auto").to_owned(),
                n => status.servers[n - 2].clone(),
            };
            lines.push("[0] Все сервисы".into());
            lines.push(format!("{target} → {route}"));
            frame.render_widget(Paragraph::new(lines.join("\n")), routes);

            let report = report_with_servers(status);
            let report_text = if report.trim().is_empty() {
                "Сведения о проверках пока недоступны."
            } else {
                report.as_ref()
            };
            let max_scroll = report_text
                .lines()
                .count()
                .saturating_sub(report_area.height as usize);
            self.scroll = self.scroll.min(max_scroll.min(u16::MAX as usize) as u16);
            frame.render_widget(
                Paragraph::new(report_text).scroll((self.scroll, 0)),
                report_area,
            );
        }

        if let Some(path) = &self.path {
            let line = render_input_row(
                "Файл подписки: ",
                path,
                true,
                input.width.saturating_sub(18) as usize,
            );
            frame.render_widget(Paragraph::new(line), input);
        } else if self.busy {
            frame.render_widget(Paragraph::new("Обращение к демону…"), input);
        } else if let Some((message, color)) = &self.message {
            frame.render_widget(
                Paragraph::new(message.as_str()).style(Style::default().fg(*color)),
                input,
            );
        }
        let hint = if self.path.is_some() {
            if let Some((error, _)) = &self.message {
                format!("{error}\nEnter — импорт  Esc — отмена")
            } else {
                "В файле: ссылки или HTTPS-адрес подписки\nEnter — импорт  Esc — отмена".into()
            }
        } else {
            let refresh = if self.status.as_ref().is_some_and(|s| s.can_refresh) {
                " [u] Загрузить"
            } else {
                ""
            };
            format!(
                "←/→ Выбор  Enter Применить  ↑↓ Отчёт  Esc\n[i] Импорт [c] Проверка [r] Отчёт{refresh}"
            )
        };
        frame.render_widget(
            Paragraph::new(hint).style(Style::default().fg(Color::Gray)),
            hints,
        );
    }
}

fn route_label(route: &str) -> &str {
    match route {
        "off" => "Обычный маршрут Hop",
        "auto" => "Автовыбор",
        value => value,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyModifiers;

    #[test]
    fn changing_a_route_requires_enter_and_can_apply_to_all_services() {
        let mut ui = SubscriptionUi::default();
        ui.receive(
            Ok(Reply {
                status: Status {
                    servers: vec!["Сервер 1".into()],
                    ..Default::default()
                },
                imported: None,
            }),
            false,
        );
        assert_eq!(
            ui.key(KeyEvent::new(KeyCode::Right, KeyModifiers::NONE)),
            None
        );
        assert_eq!(
            ui.key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
            Some(UiCommand::Subscription(Action::Set {
                target: Target::All,
                route: "auto".into()
            })),
        );
        assert!(ui.busy);
    }
}
