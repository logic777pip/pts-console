#pragma once

#include "core/Kernel.h"
#include "tools/CommandParser.h"

#include <QStringList>
#include <QWidget>

class QLineEdit;
class QPlainTextEdit;
class QPushButton;

namespace pts {

class ToolRegistry;
class ProcessRunner;

// 受授权内核管控的命令控制台。
//
// 这**不是**通用 shell。输入的命令会先被解析成结构化请求：
//   解析出工具与目标  ->  内核裁决  ->  （敏感动作）当次人工确认  ->  执行
// 每一步都进审计链。之所以不做裸 shell：一个能跑任意命令的终端会让
// 授权范围与审计链同时失效 —— 那样整个框架就只剩装饰。
class ConsolePanel : public QWidget
{
    Q_OBJECT

public:
    ConsolePanel(Kernel* kernel, ToolRegistry* registry, ProcessRunner* runner,
                 QWidget* parent = nullptr);

public slots:
    void setCommandText(const QString& text);

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    void execute();
    void stop();
    void append(const QString& text, bool isStderr = false);
    void printHelp();
    bool confirmSensitive(const QString& pendingId, const ActionRequest& req,
                          const QString& commandLine, QString* approvedBy);
    void runWithToken(const AuthorizationToken& token, const ParsedCommand& pc);

    Kernel* m_kernel = nullptr;
    ToolRegistry* m_registry = nullptr;
    ProcessRunner* m_runner = nullptr;
    CommandParser m_parser;

    QPlainTextEdit* m_output = nullptr;
    QLineEdit* m_input = nullptr;
    QPushButton* m_runButton = nullptr;
    QPushButton* m_stopButton = nullptr;

    QStringList m_history;
    int m_historyPos = 0;
};

} // namespace pts
