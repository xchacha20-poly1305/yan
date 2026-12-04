package io.github.xchacha20_poly1305.yan.cli

import com.github.ajalt.clikt.core.CliktError
import com.github.ajalt.clikt.core.PrintHelpMessage
import com.github.ajalt.clikt.core.PrintMessage
import com.github.ajalt.clikt.core.context
import com.github.ajalt.clikt.core.parse
import com.github.ajalt.clikt.core.subcommands
import io.github.xchacha20_poly1305.yan.AgeException
import java.io.IOException
import java.io.PrintStream
import kotlin.system.exitProcess

internal class CliError(
    message: String,
    cause: Throwable? = null,
) : RuntimeException(message, cause)

internal fun runCli(args: Array<String>, io: CliIo = SystemCliIo): Int {
    val command = YanCommand(io)
        .subcommands(KeygenCommand(io))
        .context {
            echoMessage = { _, message, newline, err ->
                val target = if (err) {
                    io.stderr
                } else {
                    PrintStream(io.stdout, false, Charsets.UTF_8.name())
                }
                if (newline) {
                    target.println(message)
                } else {
                    target.print(message)
                }
                target.flush()
            }
        }

    return try {
        command.parse(args)
        0
    } catch (e: PrintHelpMessage) {
        val target = if (e.error) {
            io.stderr
        } else {
            PrintStream(io.stdout, false, Charsets.UTF_8.name())
        }
        target.println(e.context?.command?.getFormattedHelp(e) ?: e.message)
        target.flush()
        e.statusCode
    } catch (e: PrintMessage) {
        val target = if (e.printError) {
            io.stderr
        } else {
            PrintStream(io.stdout, false, Charsets.UTF_8.name())
        }
        target.println(e.message)
        target.flush()
        e.statusCode
    } catch (e: CliktError) {
        val formatted = command.getFormattedHelp(e)
        if (!formatted.isNullOrEmpty()) {
            io.stderr.println(formatted)
        } else if (!e.message.isNullOrEmpty()) {
            io.stderr.println("yan: error: ${e.message}")
        }
        e.statusCode
    } catch (e: CliError) {
        io.stderr.println("yan: error: ${e.message}")
        1
    } catch (e: AgeException) {
        io.stderr.println("yan: error: ${e.message}")
        1
    } catch (e: IOException) {
        io.stderr.println("yan: error: ${e.message}")
        1
    } catch (e: IllegalArgumentException) {
        io.stderr.println("yan: error: ${e.message}")
        1
    }
}

public fun main(args: Array<String>) {
    val code = runCli(args)
    if (code != 0) {
        exitProcess(code)
    }
}
