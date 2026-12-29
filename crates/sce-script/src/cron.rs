use super::{Error, Host, Limits, MAX_RUN, execute};
use chrono::{DateTime, Local};
use croner::{
    Cron,
    parser::{CronParser, Seconds, Year},
};
use sce_config::Settings;
use std::time::{Duration, Instant};

struct Task {
    expression: Cron,
    path: String,
    timeout: Duration,
    next: Option<DateTime<Local>>,
}

fn parse(line: &str) -> Option<Result<Task, Error>> {
    let mut parts = line.split('\u{60}');
    let _name = parts.next()?;
    let spec = parts.next()?;
    // INI skips entries with fewer than three fields.
    let path = parts.next()?.to_owned();
    let timeout = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|n| *n > 0)
        .map(|n| Duration::from_secs(n.into()))
        .unwrap_or(MAX_RUN);
    let parsed = CronParser::builder()
        .seconds(Seconds::Required)
        .year(Year::Disallowed)
        .alternative_weekdays(true)
        .sloppy_ranges(true)
        .build()
        .parse(spec);
    Some(parsed.map_err(|_| Error::Script).map(|expression| Task {
        next: expression.find_next_occurrence(&Local::now(), false).ok(),
        expression,
        path,
        timeout,
    }))
}

#[derive(Default)]
pub struct Schedule {
    entries: Vec<String>,
    tasks: Vec<Task>,
}

impl Schedule {
    pub fn validate(entries: &[String]) -> bool {
        entries.iter().filter_map(|s| parse(s)).all(|r| r.is_ok())
    }

    /// Call from the application's single scheduler thread. Re-reading the
    /// same preferences must never postpone (or duplicate) a scheduled run.
    pub fn tick(&mut self, s: &Settings, host: Host) {
        if self.entries != s.tasks {
            self.entries.clone_from(&s.tasks);
            self.tasks = self
                .entries
                .iter()
                .filter_map(|line| {
                    parse(line)?
                        .map_err(|_| eprintln!("Ignored invalid cron expression"))
                        .ok()
                })
                .collect();
        }
        let now = Local::now();
        for task in &mut self.tasks {
            if sce_runtime::cancelled() {
                break;
            }
            if task.next.is_none_or(|t| t > now) {
                continue;
            }
            task.next = task.expression.find_next_occurrence(&now, false).ok();
            if let Err(err) = task.run(s, host) {
                eprintln!("Cron script failed ({err:?})");
            }
        }
    }
}

impl Task {
    fn run(&self, s: &Settings, host: Host) -> Result<(), Error> {
        let deadline = Instant::now() + Duration::from_millis(s.request_deadline_ms).min(MAX_RUN);
        let source = (host.load)(s, &self.path, deadline).map_err(|_| Error::Script)?;
        if source.is_empty() {
            return Err(Error::Script);
        }
        let limits = Limits::new(s, Instant::now() + self.timeout.min(MAX_RUN));
        execute(s, host, limits, &source, None).map(|_| ())
    }
}
