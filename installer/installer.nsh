!include "LogicLib.nsh"

; The service remains manageable by SYSTEM and local Administrators.
; Authenticated standard users receive query-only access: no STOP, DELETE,
; CHANGE_CONFIG, WRITE_DAC, or WRITE_OWNER permissions.
!define HISN_SERVICE_SDDL "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCLCSWRPWPDTLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;AU)"

!macro customInstall
  DetailPrint "Installing Hisn Windows protection service..."
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop HisnWindowsEngine'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\sc.exe" delete HisnWindowsEngine'
  Pop $0
  Sleep 1500

  nsExec::ExecToLog '"$SYSDIR\sc.exe" create HisnWindowsEngine binPath= "$INSTDIR\resources\engine\Hisn.Engine.exe" start= auto DisplayName= "Hisn Windows Protection Engine"'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "تعذر تسجيل خدمة الحماية. لم يكتمل التثبيت."
    Abort
  ${EndIf}

  nsExec::ExecToLog '"$SYSDIR\sc.exe" description HisnWindowsEngine "Hisn Windows native protection engine"'
  Pop $0

  nsExec::ExecToLog '"$SYSDIR\sc.exe" failure HisnWindowsEngine reset= 86400 actions= restart/5000/restart/15000/restart/30000'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "تعذر إعداد الاستعادة التلقائية لخدمة الحماية."
    Abort
  ${EndIf}

  nsExec::ExecToLog '"$SYSDIR\sc.exe" failureflag HisnWindowsEngine 1'
  Pop $0

  ; Apply service ACL before starting it so ordinary users cannot stop/delete
  ; the service or rewrite its configuration from Services/Task Manager.
  nsExec::ExecToLog '"$SYSDIR\sc.exe" sdset HisnWindowsEngine \"D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCLCSWRPWPDTLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;AU)\"'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "تعذر تأمين صلاحيات خدمة الحماية. لم يكتمل التثبيت."
    Abort
  ${EndIf}

  nsExec::ExecToLog '"$SYSDIR\sc.exe" start HisnWindowsEngine'
  Pop $0
!macroend

!macro customUnInstall
  ; Verify through the service; never put the password in command-line arguments.
  ; Fail closed if the helper cannot reach the service.
  DetailPrint "Verifying administrator password before uninstall..."
  ExecWait '"$INSTDIR\resources\uninstall\Hisn.UninstallGuard.exe"' $0
  \${If} $0 != 0
    MessageBox MB_ICONSTOP "لم يتم التحقق من كلمة المرور. تم إلغاء إزالة حصن ويندوز."
    Abort
  \${EndIf}

  DetailPrint "Stopping Hisn Windows protection service..."
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop HisnWindowsEngine'
  Pop $0
  Sleep 1500
  nsExec::ExecToLog '"$SYSDIR\sc.exe" delete HisnWindowsEngine'
  Pop $0
!macroend
