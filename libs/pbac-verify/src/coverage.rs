//! V3 (the implementation's `test_*` rules) and V5 (line coverage of the
//! implementation by examples, generated inputs and tests), on a regorus
//! engine of their own. Activation never runs this engine: it evaluates
//! the screened document only.

use serde_json::Value;
use toolkit_policy_evaluation::{RegoBackend, compile_screened};

use crate::catalog::ImplementationDoc;
use crate::verify::{Check, Coverage, Options, Report};

/// `package a.b` of a module.
fn package_of(module: &str) -> Option<&str> {
    module.lines().find_map(|line| {
        line.trim()
            .strip_prefix("package ")
            .map(str::trim)
            .filter(|p| !p.is_empty())
    })
}

/// Names of the `test_*` rules a module defines, in order, once each.
fn test_rules(module: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for line in module.lines() {
        let Some(rest) = line.strip_prefix("test_") else {
            continue;
        };
        let tail: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        let name = format!("test_{tail}");
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// Runs the tests and measures coverage, adding to `report`.
pub fn run(
    implementation: &ImplementationDoc,
    inputs: &[Value],
    options: &Options,
    report: &mut Report,
) {
    let mut engine = regorus::Engine::new();
    engine.set_enable_coverage(true);
    if let Err(e) = engine.add_policy(implementation.id.clone(), implementation.rego.clone()) {
        report
            .findings
            .push(warning(format!("coverage not measured: {e}")));
        return;
    }
    let Some(package) = package_of(&implementation.rego) else {
        report
            .findings
            .push(warning("coverage not measured: no `package`".to_owned()));
        return;
    };
    let rule = format!("data.{package}.{}", implementation.entrypoint);
    for input in inputs {
        engine.set_input(regorus::Value::from(input.clone()));
        // Outcomes are checked by V2/V4 on the production evaluator.
        drop(engine.eval_rule(rule.clone()));
    }
    if let Some(tests) = &implementation.tests {
        run_tests(&mut engine, tests, report);
    }
    measure(&engine, implementation, options, report);
}

fn run_tests(engine: &mut regorus::Engine, tests: &str, report: &mut Report) {
    let names = test_rules(tests);
    let (Some(package), Some(first)) = (package_of(tests), names.first()) else {
        report.findings.push(error(
            Check::Tests,
            "the test module has no `package` or no `test_*` rule".to_owned(),
        ));
        return;
    };
    if let Err(e) = compile_screened(&RegoBackend::new(), "tests", tests, first) {
        report.findings.push(error(
            Check::Tests,
            format!("the test module is refused: {e}"),
        ));
        return;
    }
    if let Err(e) = engine.add_policy("tests.rego".to_owned(), tests.to_owned()) {
        report.findings.push(error(
            Check::Tests,
            format!("the test module does not load: {e}"),
        ));
        return;
    }
    engine.set_input(regorus::Value::new_object());
    for name in names {
        report.tests_run += 1;
        match engine.eval_rule(format!("data.{package}.{name}")) {
            Ok(regorus::Value::Bool(true)) => {}
            Ok(regorus::Value::Undefined) => report
                .findings
                .push(error(Check::Tests, format!("`{name}` failed (undefined)"))),
            Ok(other) => report
                .findings
                .push(error(Check::Tests, format!("`{name}` failed ({other})"))),
            Err(e) => report
                .findings
                .push(error(Check::Tests, format!("`{name}` errored: {e}"))),
        }
    }
}

fn measure(
    engine: &regorus::Engine,
    implementation: &ImplementationDoc,
    options: &Options,
    report: &mut Report,
) {
    let Ok(coverage) = engine.get_coverage_report() else {
        return;
    };
    let Some(file) = coverage.files.iter().find(|f| f.path == implementation.id) else {
        return;
    };
    let measured = Coverage {
        covered: file.covered.len(),
        uncovered: file.not_covered.iter().copied().collect(),
    };
    let percent = measured.percent();
    if !measured.uncovered.is_empty() {
        let lines = measured
            .uncovered
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let message = format!("{percent}% of lines covered; never evaluated: lines {lines}");
        match options.min_coverage {
            Some(min) if percent < min => report.findings.push(error(
                Check::Coverage,
                format!("{message} (minimum {min}%)"),
            )),
            _ => report.findings.push(warning(message)),
        }
    }
    report.coverage = Some(measured);
}

fn error(check: Check, message: String) -> crate::verify::Finding {
    crate::verify::Finding {
        severity: crate::verify::Severity::Error,
        check,
        message,
    }
}

fn warning(message: String) -> crate::verify::Finding {
    crate::verify::Finding {
        severity: crate::verify::Severity::Warning,
        check: Check::Coverage,
        message,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn finds_packages_and_tests() {
        let module = "package a.b_test\n\nimport rego.v1\n\ntest_one if true\ntest_two := true\ntest_one if false\nnot_a_test if true\n";
        assert_eq!(super::package_of(module), Some("a.b_test"));
        assert_eq!(super::test_rules(module), ["test_one", "test_two"]);
    }
}
