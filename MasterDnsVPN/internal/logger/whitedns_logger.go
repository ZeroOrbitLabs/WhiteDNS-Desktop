package logger

// WhiteDNS: Machinef always emits (machine-readable WD_* lines the
// desktop parses), regardless of the configured log level.

import (
	"fmt"
	"io"
	"strings"
	"time"
)

func (l *Logger) logfInternal(level int, force bool, format string, args ...any) {
	if l == nil || (!force && level < l.level) {
		return
	}

	msg := format
	if len(args) != 0 {
		msg = fmt.Sprintf(format, args...)
	}

	plainMsg := msg
	if strings.IndexByte(msg, '<') >= 0 {
		plainMsg = stripColorTags(msg)
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	ts := time.Now().Format("2006/01/02 15:04:05")

	if l.fileWriter != nil {
		fileLine := ts + " " + plainLevelTexts[level] + " " + plainMsg + "\n"
		if _, err := io.WriteString(l.fileWriter, fileLine); err != nil {
			_ = l.fileWriter.Close()
			l.fileWriter = nil
		}
	}

	if l.consoleWriter != nil {
		appName := l.appNameText
		levelText := plainLevelTexts[level]
		finalMsg := plainMsg

		if l.color {
			if strings.IndexByte(msg, '<') >= 0 {
				finalMsg = renderColorTags(msg)
			} else {
				finalMsg = msg
			}
			appName = l.appNameColored
			levelText = coloredLevelTexts[level]
		}

		consoleLine := ts + " " + appName + " " + levelText + " " + finalMsg + "\n"
		_, _ = io.WriteString(l.consoleWriter, consoleLine)
	}
}

func (l *Logger) Machinef(format string, args ...any) {
	l.logfInternal(levelInfo, true, format, args...)
}
